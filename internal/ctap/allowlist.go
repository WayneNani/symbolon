package ctap

import "bytes"

// The command allow-list of 27 HB-7: the client sends nothing that could reset the key, change its PIN, change or delete a
// credential or reach vendor commands, whatever asks for it (05 SK-6).

// allowedHID reports the CTAPHID commands the client sends: INIT, CBOR and CANCEL.
func allowedHID(cmd byte) bool {
	switch cmd {
	case cmdInit, cmdCBOR, cmdCancel:
		return true
	}
	return false
}

// pinSubCommand is the subCommand field of an authenticatorClientPIN request, mgmtSubCommand that of an
// authenticatorCredentialManagement request.
type pinSubCommand struct {
	SubCommand int `cbor:"2,keyasint"`
}

type mgmtSubCommand struct {
	SubCommand int `cbor:"1,keyasint"`
}

// allowedCBOR checks a CTAP2 message (command byte and CBOR parameters) before it is framed:
// authenticatorGetInfo without parameters, authenticatorMakeCredential, authenticatorGetAssertion,
// authenticatorClientPIN with getPINRetries, getKeyAgreement, getPinToken or
// getPinUvAuthTokenUsingPinWithPermissions, and the subcommands of authenticatorCredentialManagement that list RPs and
// credentials. Anything else is ErrCommand.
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
	case cmdCredMgmt, cmdCredMgmtPrototype:
		return allowedMgmt(msg[1:])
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

// allowedMgmt checks the subcommand of an authenticatorCredentialManagement request: those that read, never the ones that
// delete a credential or change its user.
func allowedMgmt(params []byte) error {
	var r mgmtSubCommand
	if err := decMode.Unmarshal(params, &r); err != nil {
		return ErrCommand
	}
	switch r.SubCommand {
	case credMgmtRPs, credMgmtNextRP, credMgmtCreds, credMgmtNextCred:
		return nil
	}
	return ErrCommand
}
