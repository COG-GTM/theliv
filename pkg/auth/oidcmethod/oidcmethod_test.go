/*
 * Copyright FMR LLC <opensource@fidelity.com>
 *
 * SPDX-License-Identifier: Apache
 */
package oidcmethod

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/fidelity/theliv/internal/rbac"
	"github.com/golang-jwt/jwt/v4"
)

func TestUserFromTokenAcceptsOnlyConfiguredAlgorithm(t *testing.T) {
	jwtKey = make([]byte, 32)
	if _, err := rand.Read(jwtKey); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	user := &rbac.UserInfo{}
	user.Subject = "alice"

	signed, err := userJwt(ctx, user)
	if err != nil {
		t.Fatalf("userJwt: %v", err)
	}
	got, err := userFromToken(ctx, signed)
	if err != nil {
		t.Fatalf("token signed by userJwt was rejected: %v", err)
	}
	if got.Subject != "alice" {
		t.Fatalf("subject = %q, want alice", got.Subject)
	}

	for _, method := range []jwt.SigningMethod{jwt.SigningMethodHS384, jwt.SigningMethodHS512} {
		other, err := jwt.NewWithClaims(method, user).SignedString(jwtKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := userFromToken(ctx, other); err == nil {
			t.Errorf("token signed with %s was accepted", method.Alg())
		}
	}
}
