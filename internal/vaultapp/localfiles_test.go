package vaultapp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/WayneNani/symbolon/core/account"
	"github.com/WayneNani/symbolon/core/logs"
	"github.com/WayneNani/symbolon/core/sync"
	"github.com/WayneNani/symbolon/internal/devicelayer"
)

// localFiles are local files (07 CS-2) as an earlier build wrote them, under the key 32 × 07 for the holder 16 × 09: a
// changed name, associated data or encoding would lock a device out of its own files.
var localFiles = map[string]string{
	"favorites": "01df4fc8c71a2b44cf91f7913363f495e031dbf49ce50c22fd9f2f04756ce460f733b413e3910a67670fe12a" +
		"3a9c7a472958e24d0416ea05bcde583db7e3922514cac78b54a9a87613ed118c65cdf8a9d4ba21a9fac45c5b" +
		"4502f1a58dd4c69e2c04eea8d378f94a17a5189672",
	"settings": "01c79d2d67cf1a1408dfdeeea42b7040f61baf94c28b09ad4187ba5f338aedc17f1822e2a9e9ff507d30c67a" +
		"9329209eab76aa665240ad5b4e6033c313c10b5ceb675c195bf70ae9ef16a7b770141bdb923a93734c9dfa1e" +
		"093142575a2c5111d0e9b3237b10b06e52061525e070d19af0a14d3d5adb96a401763212",
	"autotype": "01a4973e4a912750759956b8dda825a99df4b53ddaea3b0241996777b86f95fce4506977c5fb69b3b767e79d" +
		"aefae72171b3d50bf6b5036099baab637b435b9a8f450c4987618cff37bb976d8f9e5a475d02de6d3d5e3b84" +
		"73cbcf4cdd63281c48",
	"security-keys": "01ad021f29e14d00feeeb925b0c225e2089fb180314fb98832132b6070093124b218acb1b0331d49d6a7bc5d" +
		"bae15c839b62998ea4f66bdcf747203add7d137903d84229c0df3811e1aa5bad08ff761d65ce060efbe30911" +
		"0a859bb5ab22614e12ce34dce020582b1a42502d8710c90c1a4a9439941465fe5c350a325dbba44adab63c57" +
		"e4e816615e56445783410f",
	"browser-releases": "01b2003e2cfcb70c31bc81ac88f694cdaf0c6e7f3a7e4abb6945d01bebffd81e1c38cf41bc207ec8d0b73852" +
		"248bc1d471c981876fba28c4cec3b3f659065a095f85f12cbc225031b61a18e1b784ba95f855b600bac9691a" +
		"bcd9fcce3c75",
	"alerts": "019e13eee5b31d87892c4824bcdb3e0cf2c1c074190e60a827430de7196d4763f751ed5b577a832b2183b3f0" +
		"bd4802b3b88054c3e22f8cfcb219e2699cfaed0c7ddd3c146dd9b48b4b425ff4c04eed3331457cfca77419d0" +
		"f738c6f54b51e1e6c64bc5",
	"browser-pairings": "a3617601667365616c656458600179f37d86c0570fb327e10575ffeda5280ad0e5b91ac9080b67f360d63d3b" +
		"f14a8fe2e7df596f1abe3ea23fc0924cf38c46245e754feba4c543d6491cdf180bcd0695de78baf06854ad35" +
		"21815bd4fb04b9bc4b9fe7fb020b5f47bb0af5f1c567636f756e74657206",
	"setup": "01f1a29ab862691386c555d6107ffee2810fa56bc8f8691d8fda0db40d5649157fe2d0cfa3f60d32575fa24d" +
		"a7bd3061bd421c81beca89a66620c4f36a60c9905d6f50433c63f0d3043a7a7dc3d668768dbda47b1e67c0dd" +
		"52a63fad1c0943714a2a44ab0004315fa276298e6fed8fe95630616f764a132dd69281779f223fd87fe7d594" +
		"e4366d2552106ca609570de99d3d116a951ff8b789d582e4a4ad6f9aa59387eadf828225863ff35d68d7106b" +
		"5a68c8b98e965244953cf745cb02a9b46e0eebaa72748466f9e7cfb2ca8040625ebd6db68ac8db",
	"device": "0186a9ccf8875c56c73ffe286b89aa7f16ef73120e2aeeba71e1ea34967d52f4db536bca3eb06b039ff701bc" +
		"f94c1645a14f28ab0e6403bc048195c47a0552fd23eec16e0110b8a41630",
}

func TestLocalFilesOfEarlierBuilds(t *testing.T) {
	_, x := paired(t)
	s := x.app.s
	s.sk, s.rec.Authority = bytes.Repeat([]byte{7}, 32), logs.ID(bytes.Repeat([]byte{9}, 16))
	raw := map[string][]byte{}
	for name, h := range localFiles {
		b, err := hex.DecodeString(h)
		must(t, err)
		raw[name] = b
		must(t, s.app.files().Save(name, b))
	}
	if must(t, s.loadFavorites()); !s.favorites[key{vault: logs.ID{1}, item: logs.ID{2}}] {
		t.Error("favourites")
	}
	if must(t, s.loadSettings()); s.settings.IdleLockMinutes != 7 || s.settings.ClipboardSeconds != 21 {
		t.Errorf("settings %+v", s.settings)
	}
	if must(t, s.loadAutoType()); !s.autoType.enabled {
		t.Error("auto-type")
	}
	if checks, found, err := s.loadKeyChecks(); err != nil || !found || !checks[logs.Hash{3}].Passed {
		t.Errorf("key checks %v, %v, %v", checks, found, err)
	}
	if l := s.loadReleases(); l.Since != 5 {
		t.Errorf("releases %+v", l)
	}
	if s.loadAlerts(); s.alerts.w.Mark != 41 {
		t.Errorf("alerts %+v", s.alerts.w)
	}
	if p, err := s.pairings(); err != nil || p.Counter != 6 {
		t.Errorf("pairings %+v, %v", p, err)
	}
	must(t, s.editPairings(func(*browserPairings) error { return nil }))
	if p, err := s.pairings(); err != nil || p.Counter != 7 { // CS-4: every write counts
		t.Errorf("changed pairings %+v, %v", p, err)
	}
	if j, err := s.app.loadSetup(s.rec, s.sk); err != nil || j.Invite != "i" {
		t.Errorf("setup %+v, %v", j, err)
	}
	// The device state of the vector opens, but it is an empty map and no account.Saved.
	if _, err := devicelayer.OpenSaved(s.sk, s.rec.Authority, raw[fileDevice]); !errors.Is(err, account.ErrSaved) ||
		strings.Contains(err.Error(), "does not open") {
		t.Errorf("device: %v", err)
	}
}

// TestLocalFileLimit: a file of the limit opens; a larger one is refused, although this device sealed it.
func TestLocalFileLimit(t *testing.T) {
	_, x := paired(t)
	s := x.app.s
	must(t, s.saveFile(fileFavorites, "content"))
	raw, err := s.app.files().Load(fileFavorites)
	must(t, err)
	var got string
	if must(t, s.loadFile(fileFavorites, len(raw), &got)); got != "content" {
		t.Errorf("content %q", got)
	}
	got = ""
	if err := s.loadFile(fileFavorites, len(raw)-1, &got); !errors.Is(err, sync.ErrState) || got != "" {
		t.Errorf("a file over the limit: %q, %v", got, err)
	}
}
