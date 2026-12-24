//go:build android

package libXray

import (
    "fmt"
    "os"
    "strconv"
    "github.com/xtls/xray-core/common/platform"
    "golang.org/x/sys/unix"
)

// SetAndroidTunFd sets the descriptor in the Go runtime environment rather
// than relying on Java's libc environment after Android loads the shared library.
// Ownership remains with VpnService; Xray duplicates the file descriptor.
func SetAndroidTunFd(fd int) error {
    if fd <= 2 { return fmt.Errorf("invalid Android TUN descriptor: %d", fd) }
    if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil { return err }
    return os.Setenv(platform.TunFdKey, strconv.Itoa(fd))
}

func GetAndroidTunFd() string {
    return os.Getenv(platform.TunFdKey)
}
