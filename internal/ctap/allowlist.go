package ctap

import "bytes"

// The command allow-list of 27 HB-7: the client sends nothing that could reset the key, change its PIN or reach
// vendor commands, whatever asks for it (05 SK-6).

// allowedHID reports the CTAPHID commands the client sends: INIT, CBOR and CANCEL.
func allowedHID(cmd byte) bool {
	switch cmd {
	case cmdInit, cmdCBOR, cmdCancel:
		return true
	}
	return false
}

// pinSubCommand is the subCommand field of an authenticatorClientPIN request.
type pinSubCommand struct {
	SubCommand int `cbor:"2,keyasint"`
}

// allowedCBOR checks a CTAP2 message (command byte and CBOR parameters) before it is framed:
// authenticatorGetInfo without parameters, authenticatorMakeCredential, authenticatorGetAssertion, and
// authenticatorClientPIN with getPINRetries, getKeyAgreement, getPinToken or
// getPinUvAuthTokenUsingPinWithPermissions. Anything else is ErrCommand.
func allowedCBOR(msg []byte) error {
	if bytes.Equal(msg, []byte{cmdGetInfo}) {
		return nil
	}
	if len(msg) == 0 {
		return ErrCommand
	}
	switch msg[0] {
	case cmdMakeCredential, cmdGetAssertion:
		return nil
	case cmdClientPIN:
		return allowedPIN(msg[1:])
	}
	return ErrCommand
}

// allowedPIN checks the subcommand of an authenticatorClientPIN request.
func allowedPIN(params []byte) error {
	var r pinSubCommand
	if err := decMode.Unmarshal(params, &r); err != nil {
		return ErrCommand
	}
	switch r.SubCommand {
	case pinGetRetries, pinGetKeyAgreement, pinGetToken, pinGetTokenWithPerms:
		return nil
	}
	return ErrCommand
}
