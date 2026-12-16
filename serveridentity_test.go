package ydentifi

import (
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"testing"
)

// The client takes a server only when the server's certificate
// names it a Ydentifi server, with exactly one URI SAN of the form
// spiffe://<trust domain>/server/<name>. No server presents another
// certificate, so the check is made on the certificate's fields.
func TestSDK022_TheServersCertificateNamesAYdentifiServer(t *testing.T) {
	uris := func(raw ...string) []*url.URL {
		out := make([]*url.URL, 0, len(raw))
		for _, r := range raw {
			u, err := url.Parse(r)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, u)
		}
		return out
	}
	cases := map[string]struct {
		uris []*url.URL
		ok   bool
	}{
		"the server's ID":            {uris("spiffe://ydentifi.local/server/main"), true},
		"a name with capitals":       {uris("spiffe://ydentifi.local/server/Main-1_a.b"), true},
		"no URI":                     {nil, false},
		"two URIs":                   {uris("spiffe://ydentifi.local/server/main", "spiffe://ydentifi.local/server/other"), false},
		"a relying party's ID":       {uris("spiffe://ydentifi.local/rp/acme"), false},
		"no name":                    {uris("spiffe://ydentifi.local/server/"), false},
		"two name segments":          {uris("spiffe://ydentifi.local/server/a/b"), false},
		"a trust domain in capitals": {uris("spiffe://Ydentifi.local/server/main"), false},
		"a port":                     {uris("spiffe://ydentifi.local:8443/server/main"), false},
		"userinfo":                   {uris("spiffe://u@ydentifi.local/server/main"), false},
		"a query":                    {uris("spiffe://ydentifi.local/server/main?x=1"), false},
		"a fragment":                 {uris("spiffe://ydentifi.local/server/main#f"), false},
		"percent-encoding":           {uris("spiffe://ydentifi.local/server/m%61in"), false},
		"the name .":                 {uris("spiffe://ydentifi.local/server/."), false},
		"the name ..":                {uris("spiffe://ydentifi.local/server/.."), false},
		"another scheme":             {uris("https://ydentifi.local/server/main"), false},
		"no scheme":                  {uris("ydentifi.local/server/main"), false},
		"the first of each class":    {uris("spiffe://a0.local/server/aA0"), true},
		"the last of each class":     {uris("spiffe://z9.local/server/zZ9"), true},
		"a colon in the name":        {uris("spiffe://ydentifi.local/server/a:b"), false},
		"an at sign in the name":     {uris("spiffe://ydentifi.local/server/a@b"), false},
		"a bracket in the name":      {uris("spiffe://ydentifi.local/server/Z["), false},
	}
	for name, c := range cases {
		cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: c.uris}}}
		if err := verifyServerIdentity(cs); (err == nil) != c.ok {
			t.Errorf("%s: verifyServerIdentity = %v, want accepted %v", name, err, c.ok)
		}
	}
	if err := verifyServerIdentity(tls.ConnectionState{}); err == nil {
		t.Error("a server that presented no certificate was accepted")
	}
}

// The TLS configuration that New installs asks for TLS 1.3 at least,
// verifies the server's chain against the CA bundle given and no other, and
// then refuses a server whose certificate does not name it a Ydentifi
// server, such as one that names a relying party.
func TestTheTLSConfigurationVerifiesTheServer(t *testing.T) {
	certPEM, keyPEM := validPair(t, "rp")
	var cfg config
	WithCert(certPEM, keyPEM)(&cfg)
	WithCA(certPEM)(&cfg)
	tlsCfg, err := (&Client{}).tlsConfig(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion %#x; want TLS 1.3", tlsCfg.MinVersion)
	}
	if tlsCfg.InsecureSkipVerify {
		t.Error("InsecureSkipVerify is set; want the server verified")
	}
	bundle := x509.NewCertPool()
	if !bundle.AppendCertsFromPEM(certPEM) {
		t.Fatal("the CA bundle holds no certificate")
	}
	if tlsCfg.RootCAs == nil || !tlsCfg.RootCAs.Equal(bundle) {
		t.Error("RootCAs is not the CA bundle given")
	}
	if tlsCfg.VerifyConnection == nil {
		t.Fatal("no VerifyConnection; want the check of the server's identity")
	}
	peer := func(raw string) tls.ConnectionState {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{u}}}}
	}
	if err := tlsCfg.VerifyConnection(peer("spiffe://ydentifi.local/server/main")); err != nil {
		t.Errorf("a server's certificate: %v; want it accepted", err)
	}
	if err := tlsCfg.VerifyConnection(peer("spiffe://ydentifi.local/rp/acme")); err == nil {
		t.Error("a relying party's certificate was accepted")
	}
}
