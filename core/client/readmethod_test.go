package client

import (
	"slices"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	authzv1 "github.com/WayneNani/symbolon/api/gen/symbolon/authz/v1"
	symbolonv1 "github.com/WayneNani/symbolon/api/gen/symbolon/v1"
)

// TestReadMethod (04 SY-11): exactly the methods that the contract allows in a Read are held, and what may be sent while
// answers are held is declared a read.
func TestReadMethod(t *testing.T) {
	rules, _ := proto.GetExtension((&symbolonv1.Query{}).ProtoReflect().Descriptor().Fields().ByName("method").Options(),
		validate.E_Field).(*validate.FieldRules)
	allowed := rules.GetString().GetIn()
	n := 0
	protoregistry.GlobalFiles.RangeFilesByPackage("symbolon.v1", func(fd protoreflect.FileDescriptor) bool {
		for i := range fd.Services().Len() {
			svc := fd.Services().Get(i)
			for j := range svc.Methods().Len() {
				md := svc.Methods().Get(j)
				in, err := protoregistry.GlobalTypes.FindMessageByName(md.Input().FullName())
				if err != nil {
					t.Fatal(err)
				}
				req := in.New().Interface()
				path := "/" + string(svc.FullName()) + "/" + string(md.Name())
				want := ""
				if slices.Contains(allowed, path) {
					want, n = path, n+1
				}
				if got := readMethod(req); got != want {
					t.Errorf("%s: read method %q, want %q", path, got, want)
				}
				p, _ := proto.GetExtension(md.Options(), authzv1.E_Privilege).(string)
				if keepsHeld(req) && !strings.HasSuffix(p, ".read") && md.Name() != "Read" {
					t.Errorf("%s with privilege %q keeps held answers", path, p)
				}
			}
		}
		return true
	})
	if n != len(allowed) || n == 0 {
		t.Fatalf("%d of %d methods exist", n, len(allowed))
	}
}
