// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package socks5

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

// TestTCPRelayDeliversReplyAfterClose checks that a reply the backend writes
// and then closes on reaches the client whole, even when the client reads it
// slowly or has already half-closed its own side. The relay used to close
// both sockets as soon as either copy direction ended: a client that
// half-closed after its request lost the whole reply, and on Windows the
// close reset the client socket and dropped the tail of a slowly read reply.
func TestTCPRelayDeliversReplyAfterClose(t *testing.T) {
	for _, tc := range []struct {
		name      string
		halfClose bool
		size      int
	}{
		{"slow_reader_22k", false, 22 << 10},
		{"slow_reader_1m", false, 1 << 20},
		{"client_half_close_22k", true, 22 << 10},
		{"client_half_close_1m", true, 1 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := make([]byte, tc.size)
			rand.Read(reply)
			request := []byte("request\n")

			backend, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			backendErr := make(chan error, 1)
			go func() {
				c, err := backend.Accept()
				if err != nil {
					backendErr <- err
					return
				}
				defer c.Close()
				got := make([]byte, len(request))
				if _, err := io.ReadFull(c, got); err != nil {
					backendErr <- err
					return
				}
				if tc.halfClose {
					// Like an HTTP/1.0 server, read to the end of the
					// request before answering.
					if _, err := io.Copy(io.Discard, c); err != nil {
						backendErr <- err
						return
					}
				}
				_, err = c.Write(reply)
				backendErr <- err
			}()

			socksLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socksLn.Close()
			go (&Server{Logf: t.Logf}).Serve(socksLn)

			c, err := net.Dial("tcp", socksLn.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			connectSOCKS(t, c, backend.Addr().(*net.TCPAddr))

			if _, err := c.Write(request); err != nil {
				t.Fatal(err)
			}
			if tc.halfClose {
				if err := c.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			// Read the reply slowly, like a client that processes it
			// as it arrives, so much of it is still unread when the
			// relay sees the backend's EOF.
			// Like an HTTP client given a Content-Length, stop at the
			// end of the reply and then close.
			var got bytes.Buffer
			buf := make([]byte, 8<<10)
			for got.Len() < len(reply) {
				n, err := c.Read(buf)
				got.Write(buf[:n])
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("after %d of %d bytes: %v", got.Len(), len(reply), err)
				}
				time.Sleep(2 * time.Millisecond)
			}
			if err := <-backendErr; err != nil {
				t.Fatalf("backend: %v", err)
			}
			if !bytes.Equal(got.Bytes(), reply) {
				t.Fatalf("got %d bytes; want the %d bytes the backend sent", got.Len(), len(reply))
			}
		})
	}
}

// connectSOCKS performs a no-auth SOCKS5 CONNECT to dst over c.
func connectSOCKS(t *testing.T, c net.Conn, dst *net.TCPAddr) {
	t.Helper()
	if _, err := c.Write([]byte{socks5Version, 1, noAuthRequired}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		t.Fatal(err)
	}
	req := []byte{socks5Version, byte(connect), 0, byte(ipv4)}
	req = append(req, dst.IP.To4()...)
	req = append(req, byte(dst.Port>>8), byte(dst.Port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	// Version, reply, reserved, IPv4 address type, 4-byte address, port.
	res := make([]byte, 10)
	if _, err := io.ReadFull(c, res); err != nil {
		t.Fatal(err)
	}
	if res[1] != byte(success) {
		t.Fatalf("CONNECT reply = %d; want success", res[1])
	}
}
