package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/google/uuid"

	"github.com/cert-herder/cert-herder/internal/port"
)

type fakeSecretsMgr struct {
	createErr   error
	putErr      error
	createCalls int
	putCalls    int
}

func (f *fakeSecretsMgr) CreateSecret(ctx context.Context, params *secretsmanager.CreateSecretInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.CreateSecretOutput, error) {
	f.createCalls++
	if f.createErr != nil {
		return nil, f.createErr
	}
	return &secretsmanager.CreateSecretOutput{ARN: aws.String("arn:test")}, nil
}

func (f *fakeSecretsMgr) PutSecretValue(ctx context.Context, params *secretsmanager.PutSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.PutSecretValueOutput, error) {
	f.putCalls++
	if f.putErr != nil {
		return nil, f.putErr
	}
	return &secretsmanager.PutSecretValueOutput{}, nil
}

func TestAWSSecretsSink_Write_CreateSecretOK(t *testing.T) {
	f := &fakeSecretsMgr{}
	s := &AWSSecretsSink{Client: f, Prefix: "/pfx", PFXPass: "pw"}
	cert := port.StoredCertificate{
		PFXBase64: "dGVzdA==",
	}
	err := s.Write(context.Background(), uuid.New(), cert)
	if err != nil {
		t.Fatal(err)
	}
	if f.createCalls != 1 || f.putCalls != 0 {
		t.Fatalf("create=%d put=%d", f.createCalls, f.putCalls)
	}
}

func TestAWSSecretsSink_Write_CreateFailsPutOK(t *testing.T) {
	f := &fakeSecretsMgr{createErr: errors.New("exists")}
	s := &AWSSecretsSink{Client: f, Prefix: "pfx", PFXPass: "pw"}
	cert := port.StoredCertificate{
		PFXBase64: "dGVzdA==",
	}
	err := s.Write(context.Background(), uuid.New(), cert)
	if err != nil {
		t.Fatal(err)
	}
	if f.createCalls != 1 || f.putCalls != 1 {
		t.Fatalf("create=%d put=%d", f.createCalls, f.putCalls)
	}
}

func TestAWSSecretsSink_Write_CreateAndPutFail(t *testing.T) {
	e1 := errors.New("create")
	e2 := errors.New("put")
	f := &fakeSecretsMgr{createErr: e1, putErr: e2}
	s := &AWSSecretsSink{Client: f, Prefix: "", PFXPass: "pw"}
	cert := port.StoredCertificate{PFXBase64: "eA=="}
	err := s.Write(context.Background(), uuid.New(), cert)
	if err == nil {
		t.Fatal("expected error")
	}
}
