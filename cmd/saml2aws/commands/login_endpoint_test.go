package commands

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStsEndpointForRegion(t *testing.T) {
	ep := stsEndpointForRegion("eusc-de-east-1")
	if assert.NotNil(t, ep) {
		assert.Equal(t, "https://sts.eusc-de-east-1.amazonaws.eu", *ep)
	}

	// Every other partition is left to the SDK's own endpoint resolution.
	for _, region := range []string{"us-east-1", "eu-west-1", "cn-north-1", "us-gov-west-1", "us-iso-east-1", ""} {
		assert.Nil(t, stsEndpointForRegion(region), region)
	}
}
