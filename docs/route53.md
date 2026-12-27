# DNS-01 with Route 53

cert-herder proves control of a name by adding a TXT record named `_acme-challenge.<name>` to the
hosted zone, and removes it afterwards. Of the configured zones, it uses the longest one that
contains the name.

## Setting up a zone

    curl -H "X-API-Key: $KEY" https://certs.example.com/api/v1/dns-zones \
      -d '{"provider": "route53", "domain": "example.com", "hosted_zone_id": "Z0123456789ABCDEFGHIJ"}'

Optional fields are `role_arn`, a role to assume for this zone, and `region`. Then create
certificates with `"challenge_type": "dns-01"`. Without a zone that contains the name, issuing
fails and says so.

cert-herder's own identity comes from the usual AWS sources: environment variables such as
`AWS_ACCESS_KEY_ID`, the shared configuration files, or the role of the container or machine. They
are read when the first dns-01 certificate is ordered, so the service also starts without them.
Restart it after changing them.

Every zone is used with that same identity, so only an administrator of the default tenant may
choose hosted zones and roles. For another tenant, create and change zones at
`/api/v1/tenants/{id}/dns-zones`. That tenant's own administrators can only read and delete them.
When upgrading from a version where they could also create zones, review the existing ones: they stay
in use.

## Permissions

Give the role or user this policy, with your own hosted zone ID. Nothing else is needed.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "route53:ListResourceRecordSets",
      "Resource": "arn:aws:route53:::hostedzone/Z0123456789ABCDEFGHIJ"
    },
    {
      "Effect": "Allow",
      "Action": "route53:ChangeResourceRecordSets",
      "Resource": "arn:aws:route53:::hostedzone/Z0123456789ABCDEFGHIJ",
      "Condition": {
        "ForAllValues:StringLike": {
          "route53:ChangeResourceRecordSetsNormalizedRecordNames": "_acme-challenge.*"
        },
        "ForAllValues:StringEquals": {
          "route53:ChangeResourceRecordSetsRecordTypes": "TXT"
        }
      }
    },
    {
      "Effect": "Allow",
      "Action": "route53:GetChange",
      "Resource": "arn:aws:route53:::change/*"
    }
  ]
}
```

If a zone names a role to assume, attach the policy to that role. The role must trust
cert-herder's own identity, which needs `sts:AssumeRole` on it.

## Names in other zones

To issue for a name whose DNS is elsewhere, create a CNAME there once:

    _acme-challenge.www.example.org.  CNAME  _acme-challenge.www-example-org.example.com.

cert-herder follows it and writes the TXT record at the target, here in the zone `example.com`.
The target must also start with `_acme-challenge.`: cert-herder refuses any other, and so does the
policy above.

## How records are changed

- Values already in the TXT record are kept, and only cert-herder's own are removed. A crash can
  leave a value behind. It does no harm, and can be deleted by hand.
- Before asking the CA to validate, cert-herder waits until Route 53 reports the change on all
  its name servers. This does not use DNS, so a firewall or a home network's own view of the
  domain (split-horizon DNS) has no effect.
- That does not show that the domain is delegated to this zone. If it is not, the CA reports that
  it found no TXT record. Compare the output of `dig NS example.com @1.1.1.1` with the zone's name
  servers.
- All changes of an order to one zone go in one request where Route 53's limits allow. AWS allows
  an account 10 requests a second, with bursts of 50. cert-herder makes at most 4 a second in
  each process and waits when throttled.
- The TXT record must be a simple one, without a routing policy.
