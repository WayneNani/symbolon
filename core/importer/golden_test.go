package importer

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/items"
)

// dump renders a result deterministically for golden comparisons (key material is shown as a placeholder; tests
// check it separately).
func dump(r *Result) string {
	var b strings.Builder
	for _, it := range r.Items {
		p := it.Plain
		fmt.Fprintf(&b, "item %s %q", p.Type, p.Title)
		if len(p.URLs) > 0 {
			fmt.Fprintf(&b, " urls=%q", p.URLs)
		}
		if len(p.Tags) > 0 {
			fmt.Fprintf(&b, " tags=%q", p.Tags)
		}
		if p.Notes != "" {
			fmt.Fprintf(&b, " notes=%q", p.Notes)
		}
		b.WriteString("\n")
		if t := p.TOTP; t != nil {
			fmt.Fprintf(&b, "  totp %s alg=%q digits=%d period=%d issuer=%q account=%q\n", hex.EncodeToString(t.Secret),
				t.Algorithm, t.Digits, t.Period, t.Issuer, t.Account)
		}
		if k := p.Passkey; k != nil {
			fmt.Fprintf(&b, "  passkey id=%x rp=%q handle=%x user=%q key=%d counter=%d bound=%v\n", k.CredentialID, k.RPID,
				k.UserHandle, k.UserName, len(k.PrivateKey), k.Counter, k.DeviceBound)
		}
		if p.SSH != nil {
			fmt.Fprintf(&b, "  ssh confirm=%v\n", p.SSH.Confirm)
		}
		for _, f := range p.Fields {
			v := f.Value
			switch f.Kind {
			case items.KindSSHPrivateKey, items.KindSSHPublicKey:
				v = "<key>"
			}
			fmt.Fprintf(&b, "  field %s %q = %q\n", f.Kind, f.Label, v)
		}
		for _, a := range it.Attachments {
			fmt.Fprintf(&b, "  att %q %s %q\n", a.Name, a.MediaType, a.Data)
		}
	}
	for _, n := range r.Skips {
		fmt.Fprintf(&b, "skip %q %s partial=%v\n", n.Title, n.Code, n.Partial)
	}
	for _, n := range r.Hints {
		fmt.Fprintf(&b, "hint %q %s\n", n.Title, n.Code)
	}
	return b.String()
}

// golden compares a dump with the expected text; with GOLDEN_PRINT set it prints the dump instead (to review and
// paste a new golden).
func golden(t *testing.T, name, got, want string) {
	t.Helper()
	if os.Getenv("GOLDEN_PRINT") != "" {
		fmt.Printf("=== %s\n%s=== end\n", name, got)
		return
	}
	if got != want {
		t.Fatalf("%s differs:\n--- got\n%s--- want\n%s", name, got, want)
	}
}

// Goldens of the format tests (reviewed; regenerate with GOLDEN_PRINT=1 go test -v -run …).
const (
	goldenKDBX4 = `item login "GitHub" urls=["https://github.com"] tags=["work" "dev"] notes="first line"
  totp 48656c6c6f21deadbeef alg="" digits=8 period=0 issuer="GitHub" account="alice"
  field username "" = "alice"
  field password "" = "s3cret"
  field hidden "Recovery" = "rc-1"
  field text "Plain" = "visible"
item note "Note only" notes="just text"
item login "TimeOtp"
  totp 00 alg="SHA256" digits=7 period=60 issuer="" account=""
item login "KeeTray"
  totp 48656c6c6f21deadbeef alg="" digits=0 period=0 issuer="" account=""
item login "Attachment"
  field username "" = "bob"
  att "file.txt" text/plain "attachment data"
item ssh-key "SSH"
  ssh confirm=true
  field ssh-private-key "" = "<key>"
  field text "UserName" = "git"
  field text "URL" = "ssh://example.org"
item ssh-key "PPK"
  field ssh-private-key "" = "<key>"
  field text "Comment" = "putty comment"
item login "Passkey"
  passkey id=010203 rp="example.org" handle=040506 user="alice" key=138 counter=0 bound=true
item login "Nested" tags=["Sub/Deeper"]
  field password "" = "n"
skip "" no content partial=false
skip "Deleted" in the trash, recycle bin or deleted partial=false
hint "SSH" KeeAgent added this key at database open; load it here with: symbolon ssh-key load
hint "SSH" KeeAgent used a lifetime constraint; set one with: symbolon ssh-agent --timeout
hint "SSH" KeeAgent destination constraints were not imported
hint "PPK" KeeAgent added this key at database open; load it here with: symbolon ssh-key load
hint "PPK" KeeAgent used a lifetime constraint; set one with: symbolon ssh-agent --timeout
hint "PPK" KeeAgent destination constraints were not imported
`

	goldenKDBX3 = `item note "B"
  att "a.bin" application/octet-stream "zipped"
  att "b.bin" application/octet-stream "plain"
`

	goldenCSV = `item login "GitHub" urls=["https://github.com" "https://gist.github.com"] tags=["a" "b" "Work/Dev"] notes="note"
  totp 48656c6c6f21deadbeef alg="" digits=0 period=0 issuer="" account=""
  field username "" = "alice"
  field password "" = "pw1"
  field text "Extra column" = "x"
item note "Memo" notes="multi\nline"
item login "example.org" urls=["https://example.org"]
item login "Bad OTP"
  field username "" = "bob"
  field password "" = "pw"
  field hidden "TOTP" = "notbase32!"
skip "" no content partial=false
skip "Bad OTP" TOTP with unsupported parameters (kept as a hidden field) partial=true
`

	goldenBitwarden = `item login "Login" urls=["https://example.org"] tags=["Work" "Team"] notes="n"
  totp 48656c6c6f alg="" digits=0 period=0 issuer="" account="x"
  passkey id=010203 rp="example.org" handle=040506 user="u" key=138 counter=3 bound=false
  field username "" = "u"
  field password "" = "p"
  field hidden "Hidden" = "h"
  field text "Text" = "t"
item note "Secure note" notes="text"
item card "Card"
  field card-holder "" = "A B"
  field card-number "" = "4111"
  field card-expiry "" = "01/2030"
  field card-cvv "" = "123"
  field text "Brand" = "Visa"
item identity "Me"
  field given-name "" = "Al"
  field family-name "" = "B"
  field email "" = "a@example.org"
  field address "" = "Street 1\n12345 Town\nDE"
  field hidden "SSN" = "x"
skip "Login" passkey without private key partial=true
skip "Key" SSH key that does not load partial=false
skip "Future" unsupported item type partial=false
skip "Gone" in the trash, recycle bin or deleted partial=false
`

	goldenCXF = `item login "Login" urls=["https://example.org"] tags=["t1" "Work" "Work/Dev"] notes="hello"
  totp 48656c6c6f21deadbeef alg="SHA256" digits=0 period=0 issuer="Ex" account=""
  passkey id=0102 rp="example.org" handle=03 user="u" key=138 counter=0 bound=false
  field username "" = "u"
  field password "" = "p"
  field hidden "" = "c"
  field email "" = "e@example.org"
  field date "" = "2024-01-01"
  field text "" = "7"
  field hidden "Generated password" = "gen"
item card "Card"
  field card-number "" = "4111"
  field card-holder "" = "A"
  field card-cvv "" = "123"
  field pin "" = "0000"
  field card-expiry "" = "2030-01"
  field text "" = "Visa"
item ssh-key "Key"
  field ssh-private-key "" = "<key>"
  field ssh-public-key "" = "<key>"
item api-key "API" urls=["https://api.example.org"]
  field api-key "" = "k"
  field username "" = "u"
item note "Wifi"
  field text "" = "net"
  field hidden "" = "wp"
item identity "Me"
  field text "given" = "Al"
  field text "surname" = "B"
  field text "city" = "Town"
item totp "OTP only"
  totp 48656c6c6f alg="SHA512" digits=0 period=0 issuer="" account=""
skip "Login" file without content (CXF files travel only with CXP) partial=true
skip "Login" item reference partial=true
skip "Login" unsupported credential type partial=true
skip "OTP only" TOTP with unsupported parameters (kept as a hidden field) partial=true
skip "OTP only" TOTP with unsupported parameters (kept as a hidden field) partial=true
skip "OTP only" TOTP with unsupported parameters (kept as a hidden field) partial=true
skip "OTP only" TOTP with unsupported parameters (kept as a hidden field) partial=true
skip "OTP only" SSH key that does not load partial=true
`

	golden1PUX = `item login "Login" urls=["https://one.example" "https://two.example" "https://three.example"] tags=["Private" "tag"] notes="notes"
  totp 48656c6c6f alg="" digits=0 period=0 issuer="" account="x"
  field username "" = "u"
  field password "" = "p"
  field hidden "pin" = "pin"
  field text "other" = "x"
  field hidden "secret" = "c"
  field email "mail" = "a@example.org"
  field email "mail2" = "b@example.org"
  field phone "tel" = "123"
  field date "born" = "1700000000"
  field text "home" = "S 1\n1 T\nde"
  att "doc.pdf" application/pdf "%PDF"
item login "Password" urls=["https://one.example" "https://two.example"] tags=["Private" "tag"]
  field password "" = "pw"
item card "Card" tags=["Private" "tag"]
  field text "URL" = "https://one.example"
  field text "URL" = "https://two.example"
  field card-number "number" = "4111"
item ssh-key "Key" tags=["Private" "tag"]
  field text "URL" = "https://one.example"
  field text "URL" = "https://two.example"
  field ssh-private-key "" = "<key>"
item api-key "API" urls=["https://one.example" "https://two.example"] tags=["Private" "tag"]
  field api-key "credential" = "tok"
item file "Doc" tags=["Private" "tag"] notes="URL: https://one.example\n\nURL: https://two.example"
  att "scan.png" image/png "png"
item note "Router" tags=["Private" "tag"] notes="n"
  field text "URL" = "https://one.example"
  field text "URL" = "https://two.example"
item file "Huge" tags=["Private" "tag"] notes="URL: https://one.example\n\nURL: https://two.example"
  att "big.bin" application/octet-stream "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
skip "Login" passkey without private key partial=true
skip "Old" archived partial=false
skip "Gone" in the trash, recycle bin or deleted partial=false
`
	goldenExportCXF = `{
  "version": {
    "major": 1,
    "minor": 0
  },
  "exporterRpId": "symbolon.space",
  "exporterDisplayName": "Symbolon",
  "timestamp": 7,
  "accounts": [
    {
      "id": "CQ",
      "username": "h",
      "email": "",
      "collections": [
        {
          "id": "AQ",
          "title": "V",
          "items": [
            {
              "item": "Bw"
            },
            {
              "item": "CA"
            },
            {
              "item": "CQ"
            },
            {
              "item": "Cg"
            },
            {
              "item": "Cw"
            },
            {
              "item": "DA"
            },
            {
              "item": "AQ"
            },
            {
              "item": "Ag"
            },
            {
              "item": "Aw"
            },
            {
              "item": "BA"
            },
            {
              "item": "BQ"
            },
            {
              "item": "Bg"
            }
          ]
        }
      ],
      "items": [
        {
          "id": "Bw",
          "title": "Full card",
          "credentials": [
            {
              "number": {
                "fieldType": "concealed-string",
                "value": "4111"
              },
              "pin": {
                "fieldType": "concealed-string",
                "value": "0000"
              },
              "type": "credit-card",
              "verificationNumber": {
                "fieldType": "concealed-string",
                "value": "123"
              }
            }
          ]
        },
        {
          "id": "CA",
          "title": "Key",
          "credentials": [
            {
              "keyComment": "laptop",
              "keyType": "ssh-ed25519",
              "privateKey": "<key>",
              "type": "ssh-key"
            }
          ]
        },
        {
          "id": "CQ",
          "title": "Key without comment",
          "credentials": [
            {
              "keyType": "ssh-ed25519",
              "privateKey": "<key>",
              "type": "ssh-key"
            }
          ]
        },
        {
          "id": "Cg",
          "title": "Full API",
          "scope": {
            "urls": [
              "https://api.example"
            ],
            "androidApps": []
          },
          "credentials": [
            {
              "key": {
                "fieldType": "concealed-string",
                "value": "k"
              },
              "type": "api-key",
              "url": {
                "fieldType": "string",
                "value": "https://api.example"
              },
              "username": {
                "fieldType": "string",
                "value": "u"
              }
            }
          ]
        },
        {
          "id": "Cw",
          "title": "Full identity",
          "credentials": [
            {
              "given": {
                "fieldType": "string",
                "value": "G"
              },
              "surname": {
                "fieldType": "string",
                "value": "F"
              },
              "type": "person-name"
            },
            {
              "streetAddress": {
                "fieldType": "string",
                "value": "Street 1"
              },
              "type": "address"
            }
          ]
        },
        {
          "id": "DA",
          "title": "Passkey",
          "credentials": [
            {
              "credentialId": "AQ",
              "key": "<key>",
              "rpId": "example.org",
              "type": "passkey",
              "userDisplayName": "u",
              "userHandle": "Ag",
              "username": "u"
            }
          ]
        },
        {
          "id": "AQ",
          "title": "L",
          "scope": {
            "urls": [
              "https://a.example",
              "https://b.example"
            ],
            "androidApps": []
          },
          "credentials": [
            {
              "password": {
                "fieldType": "concealed-string",
                "value": "p"
              },
              "type": "basic-auth",
              "username": {
                "fieldType": "string",
                "value": "u"
              }
            },
            {
              "algorithm": "sha1",
              "digits": 6,
              "issuer": "I",
              "period": 30,
              "secret": "AEBA",
              "type": "totp",
              "username": "A"
            },
            {
              "content": {
                "fieldType": "string",
                "value": "n"
              },
              "type": "note"
            },
            {
              "fields": [
                {
                  "fieldType": "string",
                  "label": "username",
                  "value": "u2"
                },
                {
                  "fieldType": "date",
                  "label": "Born",
                  "value": "2000-01-01"
                }
              ],
              "type": "custom-fields"
            }
          ],
          "tags": [
            "t"
          ]
        },
        {
          "id": "Ag",
          "title": "Only user",
          "credentials": [
            {
              "type": "basic-auth",
              "username": {
                "fieldType": "string",
                "value": "u"
              }
            },
            {
              "algorithm": "sha512",
              "digits": 8,
              "period": 60,
              "secret": "AM",
              "type": "totp"
            }
          ]
        },
        {
          "id": "Aw",
          "title": "Empty login",
          "credentials": []
        },
        {
          "id": "BA",
          "title": "C",
          "credentials": [
            {
              "expiryDate": {
                "fieldType": "year-month",
                "value": "2031-12"
              },
              "fullName": {
                "fieldType": "string",
                "value": "H"
              },
              "type": "credit-card"
            },
            {
              "fields": [
                {
                  "fieldType": "string",
                  "label": "Note",
                  "value": "x"
                }
              ],
              "type": "custom-fields"
            }
          ]
        },
        {
          "id": "BQ",
          "title": "Only surname",
          "credentials": [
            {
              "surname": {
                "fieldType": "string",
                "value": "S"
              },
              "type": "person-name"
            }
          ]
        },
        {
          "id": "Bg",
          "title": "K",
          "credentials": [
            {
              "type": "api-key",
              "username": {
                "fieldType": "string",
                "value": "u"
              }
            }
          ]
        }
      ]
    }
  ]
}
`

	goldenExportCSV = `vault,type,title,username,password,url,totp,notes,tags
V,card,Full card,,,,,"card-number: 4111
card-cvv: 123
pin: 0000",
V,ssh-key,Key,,,,,"ssh-private-key: <private key>

passphrase: unused
ssh-public-key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMKt3wp8buUuG0VQpgGxWdf5wHMgY+VPraYO/Qhl1kJz laptop",
V,ssh-key,Key without comment,,,,,"ssh-private-key: <private key>",
V,api-key,Full API,u,,https://api.example,,api-key: k,
V,identity,Full identity,,,,,"given-name: G
family-name: F
address: Street 1",
V,login,Passkey,,,,,,
V,login,L,u,p,"https://a.example
https://b.example",otpauth://totp/I:A?issuer=I&secret=AEBA,"n

username: u2
Born: 2000-01-01",t
V,login,Only user,u,,,otpauth://totp/Only%20user?algorithm=SHA512&digits=8&period=60&secret=AM,,
V,login,Empty login,,,,,,
V,card,C,,,,,"card-holder: H
card-expiry: 12/2031
Note: x",
V,identity,Only surname,,,,,family-name: S,
V,api-key,K,u,,,,,
`
)

func readFixture(t *testing.T, path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	goldenBitwardenMapping = `item identity "Full identity"
  field text "Title" = "Dr"
  field given-name "" = "A M"
  field family-name "" = "B"
  field company "" = "Co"
  field username "" = "user"
  field email "" = "e@example.org"
  field phone "" = "123"
  field address "" = "L1\nL2\nL3\nP C\nS\nX"
  field hidden "SSN" = "ssn"
  field text "Passport number" = "pp"
  field text "Licence number" = "ll"
item ssh-key "Key"
  field ssh-private-key "" = "<key>"
  field ssh-public-key "" = "<key>"
item login "UUID passkey"
  passkey id=00112233445566778899aabbccddeeff rp="example.org" handle=01 user="n" key=138 counter=0 bound=false
item card "Card"
  field card-expiry "" = "07/2031"
item login "Login only uris" urls=["https://u.example"]
`

	golden1PUXMapping = `item login "Fields" tags=["Private"]
  field username "" = "u"
  field hidden "pw-like" = "hidden"
  field text "other" = "plain"
  field text "email" = "e"
  field phone "tel" = "555"
  field text "menu" = "choice"
  field hidden "cc" = "4111"
  field text "since" = "202401"
item api-key "API" tags=["Private"]
  field api-key "credential" = "tok"
`

	goldenCSVMapping = `item login "T" urls=["https://u.example"] notes="x"
  field username "" = "user"
  field password "" = "p"
  field text "Name" = "second name"
  field text "E-Mail" = "mail@example.org"
`

	goldenCSVMappingMap = `item login "x" urls=["https://u.example"]
  field username "" = "second name"
  field password "" = "p"
  field text "Title" = "T"
  field text "User" = "user"
  field text "E-Mail" = "mail@example.org"
`

	goldenCXFMapping = `item login "Order" urls=["https://a.example"]
  totp 48656c6c6f alg="" digits=0 period=0 issuer="" account=""
  field hidden "card-number" = "1"
  field username "" = "u"
  field text "" = "net"
  field text "a" = "1"
  field text "b" = "2"
  field username "" = "au"
item card "Card only"
  field card-holder "" = "F"
  field pin "" = "9"
  field text "" = "V"
  field hidden "TOTP" = "JBSWY3DP"
item login "Bad totps"
  field username "" = "u"
skip "Bad totps" TOTP with unsupported parameters (kept as a hidden field) partial=true
skip "Bad totps" TOTP with unsupported parameters (kept as a hidden field) partial=true
skip "Bad totps" TOTP with unsupported parameters (kept as a hidden field) partial=true
skip "Bad totps" TOTP with unsupported parameters (kept as a hidden field) partial=true
`
)
