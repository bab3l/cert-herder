package acme

import (
	"crypto"

	"github.com/go-acme/lego/v4/registration"
)

type legoUser struct {
	email        string
	registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *legoUser) GetEmail() string { return u.email }

func (u *legoUser) GetRegistration() *registration.Resource { return u.registration }

func (u *legoUser) GetPrivateKey() crypto.PrivateKey { return u.key }
