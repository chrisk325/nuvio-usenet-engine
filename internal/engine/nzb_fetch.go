package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"syscall"
	"time"
)

// nzbRetryDelay separates the one retry of a download whose connection dropped.
var nzbRetryDelay = 500 * time.Millisecond

// doNZBRequest sends the NZB download. Some download links set a cookie and
// redirect back to themselves, so each download keeps its own cookies for its
// redirect chain and nothing longer. A connection that drops before any
// response is tried once more: addons behind free hosting often reset the
// first connection while they wake up.
func doNZBRequest(ctx context.Context, client *http.Client, req *http.Request) (*http.Response, error) {
	if client.Jar == nil {
		if jar, err := cookiejar.New(nil); err == nil {
			client.Jar = jar
		}
	}
	resp, err := client.Do(req)
	if err == nil || !retryableNZBError(err) || ctx.Err() != nil {
		return resp, err
	}
	timer := time.NewTimer(nzbRetryDelay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return nil, err
	case <-timer.C:
	}
	return client.Do(req.Clone(ctx))
}

// retryableNZBError is a connection that was refused, reset or closed before
// the server answered. Timeouts are not retried: the open's time is limited.
func retryableNZBError(err error) bool {
	if errors.Is(err, errPrivateNetwork) || errors.Is(err, errNZBProxy) {
		return false
	}
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// nzbFetchError names why the NZB could not be downloaded. Go's own errors
// repeat the URL, which can hold an API key, so only the cause is kept.
func nzbFetchError(ctx context.Context, err error) error {
	reason := nzbFetchReason(ctx, err)
	if reason == nil {
		return errors.New("could not download NZB")
	}
	return reason
}

func nzbFetchReason(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, errPrivateNetwork):
		return errPrivateNetwork
	case errors.Is(err, errNZBProxy):
		return errNZBProxy
	case ctx.Err() != nil:
		return &nzbFetchFailure{"the request was cancelled", err}
	case errors.Is(err, errTooManyNZBRedirects):
		return &nzbFetchFailure{"the NZB link redirected too many times", err}
	case errors.Is(err, errInvalidNZBRedirect):
		return &nzbFetchFailure{"the NZB link redirected to an address that cannot be downloaded", err}
	}
	var lookup *nzbLookupError
	if errors.As(err, &lookup) {
		return &nzbFetchFailure{lookup.describe(), err}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if dns.IsNotFound {
			return &nzbFetchFailure{"the NZB server's name was not found", err}
		}
		return &nzbFetchFailure{"the NZB server's name could not be looked up", err}
	}
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	switch {
	case errors.As(err, &unknownAuthority), errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &verification):
		return &nzbFetchFailure{"the NZB server's TLS certificate is not trusted", err}
	}
	var record tls.RecordHeaderError
	var alert tls.AlertError
	if errors.As(err, &record) || errors.As(err, &alert) {
		return &nzbFetchFailure{"the secure connection to the NZB server failed", err}
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout() {
		return &nzbFetchFailure{"the NZB server did not answer in time", err}
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return &nzbFetchFailure{"the NZB server refused the connection", err}
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return &nzbFetchFailure{"the NZB server cannot be reached from this network", err}
	case retryableNZBError(err):
		return &nzbFetchFailure{"the NZB server closed the connection", err}
	}
	return nil
}

// nzbFetchFailure keeps the cause for errors.Is while its text names it
// without the URL.
type nzbFetchFailure struct {
	reason string
	cause  error
}

func (e *nzbFetchFailure) Error() string { return "could not download NZB: " + e.reason }
func (e *nzbFetchFailure) Unwrap() error { return e.cause }
