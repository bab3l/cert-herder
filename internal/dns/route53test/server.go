// Package route53test provides a fake Route 53 API that enforces the rules of the real one.
package route53test

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const xmlns = "https://route53.amazonaws.com/doc/2013-04-01/"

// RecordSet is one record set. Names are lower case with a trailing dot; TXT values are quoted.
type RecordSet struct {
	Name          string
	Type          string
	SetIdentifier string `xml:",omitempty"`
	Weight        *int   `xml:",omitempty"`
	TTL           int    `xml:",omitempty"`
	Values        Values `xml:"ResourceRecords>ResourceRecord"`
}

// Values are encoded as one ResourceRecord element each.
type Values []string

// MarshalXML implements xml.Marshaler.
func (v Values) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	for _, s := range v {
		if err := e.EncodeElement(struct{ Value string }{s}, start); err != nil {
			return err
		}
	}
	return nil
}

// UnmarshalXML implements xml.Unmarshaler. It is called once for each element.
func (v *Values) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var rr struct{ Value string }
	err := d.DecodeElement(&rr, &start)
	*v = append(*v, rr.Value)
	return err
}

type change struct {
	Action string
	Set    RecordSet `xml:"ResourceRecordSet"`
}

// Server is a fake Route 53. Like the IAM policy in docs/route53.md, it refuses everything but
// listing records, reading changes, and changing TXT records named _acme-challenge.*.
type Server struct {
	// Delay is how long a change stays PENDING. Set it before use.
	Delay time.Duration
	// Publish, if set, gets a set's values once its change is INSYNC; none means it was deleted.
	Publish func(name string, values []string)
	// Rate and Burst, if set, throttle requests with a token bucket, as Route 53 does per account.
	Rate, Burst float64
	// Work is how long a change takes to process. Another for the same zone is refused meanwhile.
	Work time.Duration
	// LoseReply, if set, reports whether to drop the connection after applying a change.
	LoseReply func() bool
	// BeforeChange, if set, runs before each change is applied, without any lock held.
	BeforeChange func()

	mu      sync.Mutex
	zones   map[string]string // ID to domain
	sets    map[string][]RecordSet
	changes map[string]time.Time // ID to when it is INSYNC
	tokens  float64
	filled  time.Time
	refused int
	busy    map[string]bool
	calls   []string
	keys    []string
	seq     int
	last    map[string]int // name to the newest change published
	wg      sync.WaitGroup
	done    chan struct{}
}

// New returns a server holding zones, a map of hosted zone ID to domain. It works in a [synctest] bubble unless
// [Server.Listen] is called.
func New(t testing.TB, zones map[string]string) *Server {
	s := &Server{zones: map[string]string{}, sets: map[string][]RecordSet{}, changes: map[string]time.Time{}, last: map[string]int{}, busy: map[string]bool{}, done: make(chan struct{})}
	for id, domain := range zones {
		s.zones[id] = strings.TrimSuffix(domain, ".") + "."
	}
	t.Cleanup(func() { close(s.done); s.wg.Wait() })
	return s
}

// Listen makes the server reachable over the network too, and returns its URL.
func (s *Server) Listen(t testing.TB) string {
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return srv.URL
}

// RoundTrip answers a request without a network.
func (s *Server) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body == nil {
		r.Body = http.NoBody
	}
	reply := make(chan *http.Response, 1)
	go func() {
		defer close(reply)
		defer func() {
			v := recover()
			if err, _ := v.(error); v != nil && !errors.Is(err, http.ErrAbortHandler) {
				panic(v)
			}
		}()
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		reply <- w.Result()
	}()
	select {
	case res := <-reply:
		if res == nil {
			return nil, io.ErrUnexpectedEOF
		}
		return res, nil
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
}

// Config returns an AWS config for the server.
func (s *Server) Config() aws.Config {
	return aws.Config{
		Region: "us-east-1", BaseEndpoint: aws.String("http://route53.test"), HTTPClient: &http.Client{Transport: s},
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "BASE", SecretAccessKey: "secret"}, nil
		}),
	}
}

// Set stores a record set directly, replacing any with the same name, type and identifier.
func (s *Server) Set(zoneID string, rs RecordSet) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sets[zoneID] = append(slices.DeleteFunc(s.sets[zoneID], rs.sameKey), rs)
}

// TXT returns the values of the TXT set at name.
func (s *Server) TXT(zoneID, name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rs := range s.sets[zoneID] {
		if rs.Name == name && rs.Type == "TXT" {
			return slices.Clone(rs.Values)
		}
	}
	return nil
}

// All returns "name value" for every TXT value in every zone.
func (s *Server) All() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, sets := range s.sets {
		for _, rs := range sets {
			for _, v := range rs.Values {
				if rs.Type == "TXT" {
					out = append(out, rs.Name+" "+v)
				}
			}
		}
	}
	return out
}

// Refused returns how many requests were throttled.
func (s *Server) Refused() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refused
}

// throttled takes a token, or reports that there is none. s.mu must be held.
func (s *Server) throttled() bool {
	if s.Rate == 0 {
		return false
	}
	now := time.Now()
	if s.filled.IsZero() {
		s.tokens = s.Burst
	} else {
		s.tokens = min(s.Burst, s.tokens+now.Sub(s.filled).Seconds()*s.Rate)
	}
	s.filled = now
	if s.tokens < 1 {
		s.refused++
		return true
	}
	s.tokens--
	return false
}

// Calls returns the operations served.
func (s *Server) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// AccessKeys returns the access key ID of each request.
func (s *Server) AccessKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.keys)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	_, cred, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
	key, _, _ := strings.Cut(cred, "/")
	s.mu.Lock()
	s.keys = append(s.keys, key)
	throttled := s.throttled()
	s.mu.Unlock()
	if throttled {
		fail(w, http.StatusBadRequest, "Throttling", "Rate exceeded")
		return
	}

	path := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/" && strings.Contains(string(body), "Action=AssumeRole"):
		s.assumeRole(w)
	case r.Method == http.MethodGet && len(path) == 3 && path[1] == "change":
		s.getChange(w, path[2])
	case len(path) == 4 && path[1] == "hostedzone" && path[3] == "rrset" && r.Method == http.MethodGet:
		s.list(w, r, path[2])
	case len(path) == 4 && path[1] == "hostedzone" && path[3] == "rrset" && r.Method == http.MethodPost:
		if s.BeforeChange != nil {
			s.BeforeChange()
		}
		s.mu.Lock()
		busy := s.busy[path[2]]
		s.busy[path[2]] = true
		s.mu.Unlock()
		if busy {
			fail(w, http.StatusBadRequest, "PriorRequestNotComplete", "Route 53 was still processing a prior request")
			return
		}
		time.Sleep(s.Work)
		rec := httptest.NewRecorder()
		s.change(rec, path[2], body)
		s.mu.Lock()
		delete(s.busy, path[2])
		s.mu.Unlock()
		if s.LoseReply != nil && s.LoseReply() {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	default:
		fail(w, http.StatusForbidden, "AccessDenied", "not authorized: "+r.Method+" "+r.URL.Path)
	}
}

func (s *Server) assumeRole(w http.ResponseWriter) {
	s.record("AssumeRole")
	_, _ = fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials>
<AccessKeyId>ASSUMED</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>%s</Expiration>
</Credentials></AssumeRoleResult></AssumeRoleResponse>`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
}

func (s *Server) record(call string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
}

type changeInfo struct {
	ID          string `xml:"Id"`
	Status      string
	SubmittedAt string
}

func (s *Server) getChange(w http.ResponseWriter, id string) {
	s.record("GetChange")
	s.mu.Lock()
	at, ok := s.changes[id]
	s.mu.Unlock()
	if !ok {
		fail(w, http.StatusNotFound, "NoSuchChange", id)
		return
	}
	reply(w, struct {
		XMLName    xml.Name `xml:"GetChangeResponse"`
		ChangeInfo changeInfo
	}{ChangeInfo: info(id, at)})
}

func info(id string, inSyncAt time.Time) changeInfo {
	status := "INSYNC"
	if time.Now().Before(inSyncAt) {
		status = "PENDING"
	}
	return changeInfo{ID: "/change/" + id, Status: status, SubmittedAt: time.Now().UTC().Format(time.RFC3339)}
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, zone string) {
	s.record("ListResourceRecordSets")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.zones[zone] == "" {
		fail(w, http.StatusNotFound, "NoSuchHostedZone", zone)
		return
	}
	q := r.URL.Query()
	limit, err := strconv.Atoi(q.Get("maxitems"))
	if err != nil {
		limit = 300
	}
	start := RecordSet{Name: q.Get("name"), Type: q.Get("type"), SetIdentifier: q.Get("identifier")}
	sets := slices.Clone(s.sets[zone])
	slices.SortFunc(sets, compare)
	sets = slices.DeleteFunc(sets, func(rs RecordSet) bool { return start.Name != "" && compare(rs, start) < 0 })
	out := struct {
		XMLName              xml.Name    `xml:"ListResourceRecordSetsResponse"`
		Sets                 []RecordSet `xml:"ResourceRecordSets>ResourceRecordSet"`
		IsTruncated          bool
		MaxItems             int
		NextRecordName       string `xml:",omitempty"`
		NextRecordType       string `xml:",omitempty"`
		NextRecordIdentifier string `xml:",omitempty"`
	}{Sets: sets, MaxItems: limit}
	if len(sets) > limit {
		next := sets[limit]
		out.Sets, out.IsTruncated = sets[:limit], true
		out.NextRecordName, out.NextRecordType, out.NextRecordIdentifier = next.Name, next.Type, next.SetIdentifier
	}
	reply(w, out)
}

// compare orders by name with its labels reversed and a final dot, then type, as Route 53 does.
// So a-b.example.com comes before a.example.com.
func compare(a, b RecordSet) int {
	key := func(rs RecordSet) string {
		labels := strings.Split(strings.Trim(rs.Name, "."), ".")
		slices.Reverse(labels)
		return strings.Join(labels, ".") + "."
	}
	if c := strings.Compare(key(a), key(b)); c != 0 {
		return c
	}
	if c := strings.Compare(a.Type, b.Type); c != 0 {
		return c
	}
	return strings.Compare(a.SetIdentifier, b.SetIdentifier)
}

func (s *Server) change(w http.ResponseWriter, zone string, body []byte) {
	s.record("ChangeResourceRecordSets")
	var req struct {
		Changes []change `xml:"ChangeBatch>Changes>Change"`
	}
	if err := xml.Unmarshal(body, &req); err != nil || len(req.Changes) == 0 {
		fail(w, http.StatusBadRequest, "InvalidInput", fmt.Sprint("bad request: ", err))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.zones[zone] == "" {
		fail(w, http.StatusNotFound, "NoSuchHostedZone", zone)
		return
	}
	values, chars := 0, 0
	for _, c := range req.Changes {
		n := 1
		if c.Action == "UPSERT" {
			n = 2
		}
		for _, v := range c.Set.Values {
			values, chars = values+n, chars+n*len(v)
		}
	}
	if values > 1000 || chars > 32000 {
		fail(w, http.StatusBadRequest, "InvalidInput", "too many ResourceRecord elements or characters")
		return
	}
	sets := slices.Clone(s.sets[zone])
	touched := map[string]bool{}
	var problems []string
	for _, c := range req.Changes {
		c.Set.Name = strings.ToLower(strings.TrimSuffix(c.Set.Name, ".")) + "."
		if c.Set.Type != "TXT" || !strings.HasPrefix(c.Set.Name, "_acme-challenge.") {
			fail(w, http.StatusForbidden, "AccessDenied", "not authorized to change "+c.Set.Type+" "+c.Set.Name)
			return
		}
		touched[c.Set.Name] = true
		var problem string
		if sets, problem = apply(sets, c, s.zones[zone]); problem != "" {
			problems = append(problems, problem)
		}
	}
	if problems != nil {
		w.WriteHeader(http.StatusBadRequest)
		reply(w, struct {
			XMLName  xml.Name `xml:"InvalidChangeBatch"`
			Messages []string `xml:"Messages>Message"`
		}{Messages: problems})
		return
	}
	s.sets[zone] = sets
	s.seq++
	id := fmt.Sprintf("C%d", s.seq)
	inSyncAt := time.Now().Add(s.Delay)
	s.changes[id] = inSyncAt
	for name := range touched {
		var values []string
		for _, rs := range sets {
			if rs.Name == name {
				values = append(values, rs.Values...)
			}
		}
		s.publishLater(name, values, s.seq)
	}
	reply(w, struct {
		XMLName    xml.Name `xml:"ChangeResourceRecordSetsResponse"`
		ChangeInfo changeInfo
	}{ChangeInfo: info(id, inSyncAt)})
}

func (s *Server) publishLater(name string, values []string, seq int) {
	if s.Publish == nil {
		return
	}
	run := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if seq > s.last[name] {
			s.last[name] = seq
			s.Publish(name, values)
		}
	}
	// A little early, so that DNS never lags behind INSYNC.
	s.wg.Go(func() {
		select {
		case <-s.done:
		case <-time.After(s.Delay * 9 / 10):
			run()
		}
	})
}

func apply(sets []RecordSet, c change, zone string) (after []RecordSet, problem string) {
	rs := c.Set
	id := fmt.Sprintf("[name='%s', type='%s']", rs.Name, rs.Type)
	if rs.Name != zone && !strings.HasSuffix(rs.Name, "."+zone) {
		return sets, fmt.Sprintf("RRSet with DNS name %s is not permitted in zone %s", rs.Name, zone)
	}
	if rs.TTL <= 0 || len(rs.Values) == 0 {
		return sets, "Invalid request: a simple record set needs a TTL and values"
	}
	seen := map[string]bool{}
	for _, v := range rs.Values {
		if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			return sets, "Invalid Resource Record: FATAL problem: InvalidCharacterString (Value should be enclosed in quotation marks)"
		}
		if seen[v] {
			return sets, "Duplicate Resource Record: '" + v + "'"
		}
		seen[v] = true
	}
	at := slices.IndexFunc(sets, rs.sameKey)
	switch c.Action {
	case "DELETE":
		if at < 0 {
			return sets, "Tried to delete resource record set " + id + " but it was not found"
		}
		if old := sets[at]; old.TTL != rs.TTL || !sameValues(old.Values, rs.Values) {
			return sets, "Tried to delete resource record set " + id + " but the values provided do not match the current values"
		}
		return slices.Delete(slices.Clone(sets), at, at+1), ""
	case "CREATE":
		if at >= 0 {
			return sets, "Tried to create resource record set " + id + " but it already exists"
		}
	case "UPSERT":
		if at >= 0 {
			sets = slices.Delete(slices.Clone(sets), at, at+1)
		}
	default:
		return sets, "unknown action " + c.Action
	}
	for _, o := range sets {
		if o.Name == rs.Name && o.Type == "CNAME" {
			return sets, "RRSet of type TXT with DNS name " + rs.Name + " is not permitted because a conflicting RRSet of type CNAME with the same DNS name already exists"
		}
		if o.Name == rs.Name && o.Type == rs.Type && o.SetIdentifier != "" {
			return sets, "RRSet with DNS name " + rs.Name + ", type TXT cannot be created because a non-simple RRSet with the same name and type exists"
		}
	}
	return append(slices.Clone(sets), rs), ""
}

func (rs RecordSet) sameKey(o RecordSet) bool {
	return rs.Name == o.Name && rs.Type == o.Type && rs.SetIdentifier == o.SetIdentifier
}

func sameValues(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func reply(w http.ResponseWriter, v any) {
	out, err := xml.Marshal(v)
	if err != nil {
		panic(err)
	}
	// The SDK ignores the namespace, but real responses have one.
	_, _ = io.WriteString(w, xml.Header+strings.Replace(string(out), ">", ` xmlns="`+xmlns+`">`, 1))
}

func fail(w http.ResponseWriter, status int, code, message string) {
	w.WriteHeader(status)
	reply(w, struct {
		XMLName xml.Name `xml:"ErrorResponse"`
		Code    string   `xml:"Error>Code"`
		Message string   `xml:"Error>Message"`
	}{Code: code, Message: message})
}
