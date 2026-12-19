package wireproxy

import (
	"net"
	"path/filepath"
	"testing"
)

func TestListenReplacesStaleUnixSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.sock")

	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()

	listener, err := listen(SplitBindAddress("unix:" + path))
	if err != nil {
		t.Fatalf("stale socket was not replaced: %v", err)
	}
	defer func() { _ = listener.Close() }()

	if _, err := listen("unix", path); err == nil {
		t.Fatal("socket of a live listener was replaced")
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("live listener lost its socket: %v", err)
	}
	_ = conn.Close()
}
