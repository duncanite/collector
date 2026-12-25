package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.farcloser.world/xos"

	"github.com/duncanite/go-arris/sb8200/sb8200test"
	"github.com/duncanite/go-unifi/console/consoletest"

	"github.com/duncanite/collector/internal/cli"
	"github.com/duncanite/collector/internal/plugins/arris"
	"github.com/duncanite/collector/internal/plugins/ipfix"
	"github.com/duncanite/collector/internal/plugins/otlp"
	"github.com/duncanite/collector/internal/plugins/unifi"
	"github.com/duncanite/collector/internal/plugins/unifisyslog"
)

// patience bounds every wait on the collector.
const patience = 30 * time.Second

//nolint:gochecknoglobals // the one flag of the test binary
var update = flag.Bool("update", false, "rewrite the golden files from what the collector writes")

// write is one request a store received.
type write struct {
	path     string
	query    string
	body     string
	kind     string
	encoding string
}

// store stands for VictoriaMetrics: it keeps the writes it is sent, and
// answers the first `refuse` of them with an error.
type store struct {
	server *httptest.Server
	writes chan write

	mu     sync.Mutex
	refuse int
}

func newStore(t *testing.T, refuse int) *store {
	t.Helper()

	const backlog = 16

	st := &store{writes: make(chan write, backlog), refuse: refuse}

	st.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)

			return
		}

		st.mu.Lock()
		refused := st.refuse > 0

		if refused {
			st.refuse--
		}
		st.mu.Unlock()

		if refused {
			http.Error(w, "no room", http.StatusInternalServerError)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}

		// A write nobody reads waits no longer than its request: a test
		// that failed ends, and the server's Close with it.
		select {
		case st.writes <- write{
			path: r.URL.Path, query: r.URL.RawQuery, body: string(body),
			kind: r.Header.Get("Content-Type"), encoding: r.Header.Get("Content-Encoding"),
		}:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(st.server.Close)

	return st
}

// next is the store's next write, or the test's failure.
func (st *store) next(t *testing.T) write {
	t.Helper()

	select {
	case got := <-st.writes:
		return got
	case <-time.After(patience):
		t.Fatal("nothing reached the metrics store")

		return write{}
	}
}

// anywhere is a listening address whose port the system picks when the
// collector takes it: a port a test picked beforehand is one another
// test's server may hold by then.
const anywhere = "127.0.0.1:0"

// bound is a "listening" line of the collector's log: the plugin that
// listens, and the address it holds.
type bound struct {
	plugin  string
	address string
}

// boundKey is the key a run's context holds the channel of its line
// under.
type boundKey struct{}

// ears is the handler of the collector's own log for these tests: a
// "listening" line goes to the run that logged it, by the run's context,
// and every line goes on to the handler beneath.
type ears struct{ slog.Handler }

func (e ears) Handle(ctx context.Context, record slog.Record) error {
	if lines, ok := ctx.Value(boundKey{}).(chan bound); ok && record.Message == "listening" {
		var line bound

		record.Attrs(func(attr slog.Attr) bool {
			switch attr.Key {
			case "plugin":
				line.plugin = attr.Value.String()
			case "address":
				line.address = attr.Value.String()
			}

			return true
		})

		select {
		case lines <- line:
		default:
		}
	}

	return e.Handler.Handle(ctx, record)
}

func (e ears) WithAttrs(attrs []slog.Attr) slog.Handler { return ears{e.Handler.WithAttrs(attrs)} }

func (e ears) WithGroup(name string) slog.Handler { return ears{e.Handler.WithGroup(name)} }

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(ears{slog.NewTextHandler(os.Stderr, nil)}))

	m.Run()
}

// collector is a run of the command, started by start and ended by stop.
type collector struct {
	cancel context.CancelFunc
	done   chan int
	stderr *bytes.Buffer
	// bound is the run's "listening" line, once it is logged.
	bound chan bound
}

func start(t *testing.T, args ...string) *collector {
	t.Helper()

	lines := make(chan bound, 1)

	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), boundKey{}, lines))
	col := &collector{cancel: cancel, done: make(chan int, 1), stderr: &bytes.Buffer{}, bound: lines}

	go func() {
		col.done <- cli.Run(
			ctx, args, col.stderr,
			arris.New(), ipfix.New(), otlp.New(), unifi.New(), unifisyslog.New(),
		)
	}()

	t.Cleanup(cancel)

	return col
}

// stop ends the run and returns its exit status and what it printed.
func (col *collector) stop(t *testing.T) (code int, stderr string) {
	t.Helper()

	col.cancel()

	return col.wait(t)
}

// wait is for a run that ends by itself.
func (col *collector) wait(t *testing.T) (code int, stderr string) {
	t.Helper()

	select {
	case code = <-col.done:
		return code, col.stderr.String()
	case <-time.After(patience):
		t.Fatal("the collector did not end")

		return 0, ""
	}
}

// listening is the address a run started on anywhere holds: the collector
// says it once the port is its own, under the name of the plugin that
// listens, so whatever is sent there reaches it and nobody else. A run has
// one listener here.
func (col *collector) listening(t *testing.T, plugin string) string {
	t.Helper()

	select {
	case line := <-col.bound:
		if line.plugin != plugin {
			t.Fatalf("the address %q was said by the plugin %q, want %q", line.address, line.plugin, plugin)
		}

		return line.address
	case code := <-col.done:
		t.Fatalf("the collector ended before it listened, exit %d:\n%s", code, col.stderr.String())
	case <-time.After(patience):
		t.Fatal("the collector never said where it listens")
	}

	return ""
}

// modem starts the stand-in modem and returns it with the flags that
// reach it and the store.
func modem(t *testing.T, st *store, interval string) (*sb8200test.Modem, []string) {
	t.Helper()

	fake := sb8200test.New()
	t.Cleanup(fake.Close)

	return fake, []string{
		"--enable", "arris",
		"--metrics-url", st.server.URL,
		"--arris.host", strings.TrimPrefix(fake.URL(), "https://"),
		"--arris.fingerprint", fake.Fingerprint(),
		"--arris.interval", interval,
	}
}

// untimed is a write's lines without the time that ends each.
func untimed(t *testing.T, body string) string {
	t.Helper()

	var out strings.Builder

	for line := range strings.SplitSeq(strings.TrimSuffix(body, "\n"), "\n") {
		cut := strings.LastIndexByte(line, ' ')
		if cut < 0 {
			t.Fatalf("a line with no time: %q", line)
		}

		out.WriteString(line[:cut])
		out.WriteByte('\n')
	}

	return out.String()
}

func TestTheModemReachesTheMetricsStore(t *testing.T) {
	t.Setenv("ARRIS_PASSWORD", sb8200test.Password)

	st := newStore(t, 0)
	fake, args := modem(t, st, "1h")

	col := start(t, args...)
	got := st.next(t)

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	if got.path != "/api/v1/import/prometheus" {
		t.Errorf("the write went to %q", got.path)
	}

	if fake.Logins() != 1 || fake.Logouts() != 1 || fake.LoggedIn() {
		t.Errorf(
			"the modem saw %d logins and %d logouts, a session left: %v",
			fake.Logins(),
			fake.Logouts(),
			fake.LoggedIn(),
		)
	}

	golden := filepath.Join("testdata", "arris.golden")
	sent := untimed(t, got.body)

	if *update {
		if err := xos.WriteFile(golden, []byte(sent), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	want, err := xos.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}

	if sent != string(want) {
		t.Errorf("the metrics store was sent:\n%s\nwant, from %s:\n%s", sent, golden, want)
	}
}

func TestAStopInTheMiddleOfAReadLeavesNoSession(t *testing.T) {
	t.Setenv("ARRIS_PASSWORD", sb8200test.Password)

	st := newStore(t, 0)
	fake, args := modem(t, st, "1h")

	col := start(t, args...)

	// Stopped as soon as the modem has taken the login, before the pages
	// are read.
	for deadline := time.Now().Add(patience); fake.Logins() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the collector never logged in")
		}

		time.Sleep(time.Millisecond)
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	if fake.LoggedIn() || fake.Logouts() != fake.Logins() {
		t.Errorf("a session was left on the modem: %d logins, %d logouts", fake.Logins(), fake.Logouts())
	}
}

func TestAModemThatRefusesIsWrittenAsDown(t *testing.T) {
	t.Setenv("ARRIS_PASSWORD", "not the password")

	st := newStore(t, 0)
	_, args := modem(t, st, "1h")

	col := start(t, args...)

	if got := untimed(t, st.next(t).body); got != "arris_up{job=\"arris\"} 0\n" {
		t.Errorf("the metrics store was sent:\n%s", got)
	}

	// The collector goes on: a modem that refuses is not a reason to stop.
	select {
	case code := <-col.done:
		t.Fatalf("the collector ended, exit %d:\n%s", code, col.stderr.String())
	default:
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

func TestAWriteTheStoreRefusesIsLost(t *testing.T) {
	t.Setenv("ARRIS_PASSWORD", sb8200test.Password)

	st := newStore(t, 1)
	fake, args := modem(t, st, "300ms")

	col := start(t, args...)

	first, second := st.next(t), st.next(t)

	// The second write is the next read's, at its time: the refused one was
	// not sent again, so each write has a login of its own behind it.
	if logins := fake.Logins(); logins < 2 {
		t.Errorf("two writes after %d logins: the refused write was sent again", logins)
	}

	if !strings.HasPrefix(first.body, "arris_up{job=\"arris\"} 1 ") ||
		!strings.HasPrefix(second.body, "arris_up{job=\"arris\"} 1 ") {
		t.Errorf("the writes do not start with arris_up 1:\n%s\n%s", first.body, second.body)
	}

	if first.body == second.body {
		t.Error("the second write is the first, byte for byte: it was sent again")
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

func TestWhatADeploymentGetsWrong(t *testing.T) {
	st := newStore(t, 0)
	_, args := modem(t, st, "1h")

	without := func(dropped string) []string {
		out := []string{}

		for index := 0; index < len(args); index += 2 {
			if args[index] != dropped {
				out = append(out, args[index], args[index+1])
			}
		}

		return out
	}

	for name, test := range map[string]struct {
		args     []string
		password string
		code     int
		says     string
	}{
		"nothing enabled":      {without("--enable"), sb8200test.Password, cli.ExitUsage, "no plugin is enabled"},
		"an unknown plugin":    {append(without("--enable"), "--enable", "arris,toaster"), sb8200test.Password, cli.ExitUsage, `no such plugin: "toaster"`},
		"no metrics store":     {without("--metrics-url"), sb8200test.Password, cli.ExitError, "arris: it writes metrics and --metrics-url is empty"},
		"a store with no host": {append(without("--metrics-url"), "--metrics-url", "nowhere"), sb8200test.Password, cli.ExitUsage, "no scheme or no host"},
		"an unknown flag":      {append(args, "--arris.password", "x"), sb8200test.Password, cli.ExitUsage, "flag provided but not defined"},
		"no modem address":     {without("--arris.host"), sb8200test.Password, cli.ExitError, "arris: --arris.host is empty"},
		"a modem address that is a URL": {
			append(without("--arris.host"), "--arris.host", "http://modem.example"),
			sb8200test.Password, cli.ExitError, "arris: --arris.host: not a host",
		},
		"a modem address no certificate can be pinned to": {
			append(without("--arris.host"), "--arris.host", "modem.example."),
			sb8200test.Password, cli.ExitError, "arris: --arris.host: not a host",
		},
		"no fingerprint":      {without("--arris.fingerprint"), sb8200test.Password, cli.ExitError, "arris: --arris.fingerprint is empty"},
		"no password":         {args, "", cli.ExitError, "arris: ARRIS_PASSWORD is empty"},
		"an interval of zero": {append(without("--arris.interval"), "--arris.interval", "0s"), sb8200test.Password, cli.ExitError, "arris: --arris.interval is not above zero"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("ARRIS_PASSWORD", test.password)

			code, stderr := start(t, test.args...).wait(t)
			if code != test.code || !strings.Contains(stderr, test.says) {
				t.Errorf("exit = %d, want %d and %q:\n%s", code, test.code, test.says, stderr)
			}
		})
	}

	select {
	case got := <-st.writes:
		t.Errorf("a refused configuration wrote to the store: %q", got.body)
	default:
	}
}

// send sends one datagram to address, which the collector holds, and
// returns the write the store is sent for it.
func send(t *testing.T, st *store, address, datagram string) write {
	t.Helper()

	var dialer net.Dialer

	conn, err := dialer.DialContext(t.Context(), "udp", address)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = conn.Close() }()

	if _, err = conn.Write([]byte(datagram)); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-st.writes:
		return got
	case <-time.After(patience):
		t.Fatal("no line reached the logs store")

		return write{}
	}
}

func TestUniFiSyslogReachesTheLogsStore(t *testing.T) {
	t.Parallel()

	st := newStore(t, 0)

	col := start(t,
		"--enable", "unifi-syslog",
		"--logs-url", st.server.URL,
		"--unifi-syslog.listen", anywhere,
		"--unifi-syslog.location", "America/Los_Angeles",
	)
	address := col.listening(t, "unifi-syslog")

	// A line of this minute, stamped as a device in Los Angeles stamps it:
	// to the second, with no year and no zone.
	location, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}

	sent := time.Now().In(location).Truncate(time.Second)

	got := send(t, st, address, "<14>"+sent.Format(time.Stamp)+" Gateway Gateway mcad[4588]: the text\n")

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	query, err := url.ParseQuery(got.query)
	if err != nil {
		t.Fatal(err)
	}

	if got.path != "/insert/jsonline" || query.Get("_stream_fields") != "job,network.peer.address" ||
		query.Get("_msg_field") != "_msg" || query.Get("_time_field") != "_time" {
		t.Errorf("the write went to %q with %q", got.path, got.query)
	}

	var line map[string]string

	if err = json.Unmarshal([]byte(strings.SplitN(got.body, "\n", 2)[0]), &line); err != nil {
		t.Fatalf("the logs store was sent %q: %v", got.body, err)
	}

	for name, want := range map[string]string{
		"_msg":                 "the text",
		"job":                  "unifi-syslog",
		"host.name":            "Gateway",
		"service.name":         "mcad",
		"process.pid":          "4588",
		"severity_text":        "info",
		"syslog.facility":      "user",
		"network.peer.address": "127.0.0.1",
	} {
		if line[name] != want {
			t.Errorf("%s is %q, want %q, in %q", name, line[name], want, got.body)
		}
	}

	// The year and the zone are the reading's and the deployment's: the
	// line has neither.
	at, err := time.Parse(time.RFC3339Nano, line["_time"])
	if err != nil || !at.Equal(sent) {
		t.Errorf("_time is %q, want %s: %v", line["_time"], sent.UTC().Format(time.RFC3339), err)
	}
}

func TestALineTheStoreRefusesIsLost(t *testing.T) {
	t.Parallel()

	st := newStore(t, 1)

	col := start(t,
		"--enable", "unifi-syslog",
		"--logs-url", st.server.URL,
		"--unifi-syslog.listen", anywhere,
	)
	address := col.listening(t, "unifi-syslog")

	// The first line the store sees is refused; the collector goes on to
	// the next and does not send the first again.
	first := send(t, st, address, "<14>Nov 15 15:54:49 Gateway Gateway mcad[1]: one\n")
	second := send(t, st, address, "<14>Nov 15 15:54:50 Gateway Gateway mcad[1]: two\n")

	if !strings.Contains(first.body, `"_msg":"one"`) || !strings.Contains(second.body, `"_msg":"`) {
		t.Errorf("the store was sent %q then %q", first.body, second.body)
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

func TestWhatADeploymentGetsWrongForSyslog(t *testing.T) {
	t.Parallel()

	st := newStore(t, 0)

	for name, test := range map[string]struct {
		args []string
		says string
	}{
		"no logs store": {
			[]string{"--enable", "unifi-syslog", "--unifi-syslog.listen", "127.0.0.1:0"},
			"unifi-syslog: it writes logs and --logs-url is empty",
		},
		"no address": {
			[]string{"--enable", "unifi-syslog", "--logs-url", st.server.URL},
			"unifi-syslog: --unifi-syslog.listen is empty",
		},
		"a time zone that is none": {
			[]string{
				"--enable", "unifi-syslog", "--logs-url", st.server.URL,
				"--unifi-syslog.listen", "127.0.0.1:0", "--unifi-syslog.location", "Mars/Olympus",
			},
			"unifi-syslog: --unifi-syslog.location:",
		},
		"an address that is none": {
			[]string{"--enable", "unifi-syslog", "--logs-url", st.server.URL, "--unifi-syslog.listen", "nowhere"},
			"unifi-syslog: --unifi-syslog.listen:",
		},
	} {
		code, stderr := start(t, test.args...).wait(t)
		if code != cli.ExitError || !strings.Contains(stderr, test.says) {
			t.Errorf("%s: exit = %d, want %d and %q:\n%s", name, code, cli.ExitError, test.says, stderr)
		}
	}
}

// flows is an IPFIX message of one template and two flows by it, exported
// now.
func flows() string {
	var out []byte

	for _, value := range []uint16{
		10, 60, // version, and the length of all of this
	} {
		out = binary.BigEndian.AppendUint16(out, value)
	}

	out = binary.BigEndian.AppendUint32(out, uint32(time.Now().Unix())) // export time
	out = binary.BigEndian.AppendUint32(out, 0)                         // sequence
	out = binary.BigEndian.AppendUint32(out, 1)                         // observation domain

	for _, value := range []uint16{
		2, 20, 256, 3, // a template set of one template, numbered 256, of three fields:
		8, 4, // sourceIPv4Address
		12, 4, // destinationIPv4Address
		1, 2, // octetDeltaCount, in two octets
		256, 24, // a data set by it: two records of ten octets
	} {
		out = binary.BigEndian.AppendUint16(out, value)
	}

	out = append(out,
		192, 0, 2, 7, 198, 51, 100, 9, 0x05, 0x39,
		192, 0, 2, 8, 198, 51, 100, 9, 0x00, 0x2a,
	)

	return string(out)
}

func TestFlowsReachTheLogsStore(t *testing.T) {
	t.Parallel()

	st := newStore(t, 0)

	col := start(t, "--enable", "ipfix", "--logs-url", st.server.URL, "--ipfix.listen", anywhere)
	address := col.listening(t, "ipfix")

	sent := time.Now().Truncate(time.Second)
	got := send(t, st, address, flows())

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	query, err := url.ParseQuery(got.query)
	if err != nil {
		t.Fatal(err)
	}

	if got.path != "/insert/jsonline" || query.Get("_stream_fields") != "job,network.peer.address" {
		t.Errorf("the write went to %q with %q", got.path, got.query)
	}

	// The datagram's two flows, in the one write.
	lines := strings.Split(strings.TrimSuffix(got.body, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("the logs store was sent %d lines, want the two flows: %q", len(lines), got.body)
	}

	var line map[string]string

	if err = json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatalf("the logs store was sent %q: %v", got.body, err)
	}

	for name, want := range map[string]string{
		"_msg":                      "192.0.2.7 > 198.51.100.9 1337 bytes",
		"job":                       "ipfix",
		"source.address":            "192.0.2.7",
		"destination.address":       "198.51.100.9",
		"ipfix.octetDeltaCount":     "1337",
		"ipfix.observationDomainId": "1",
		"ipfix.templateId":          "256",
		"network.peer.address":      "127.0.0.1",
	} {
		if line[name] != want {
			t.Errorf("%s is %q, want %q, in %q", name, line[name], want, got.body)
		}
	}

	// A flow that gives no time of its own is dated by its export, which
	// is to the second.
	at, err := time.Parse(time.RFC3339Nano, line["_time"])
	if err != nil || at.Before(sent) || at.After(time.Now()) {
		t.Errorf("_time is %q, want the export's, from %s on: %v", line["_time"], sent.UTC().Format(time.RFC3339), err)
	}
}

func TestWhatADeploymentGetsWrongForFlows(t *testing.T) {
	t.Parallel()

	st := newStore(t, 0)

	for name, test := range map[string]struct {
		args []string
		says string
	}{
		"no logs store": {
			[]string{"--enable", "ipfix", "--ipfix.listen", "127.0.0.1:0"},
			"ipfix: it writes logs and --logs-url is empty",
		},
		"no address": {
			[]string{"--enable", "ipfix", "--logs-url", st.server.URL},
			"ipfix: --ipfix.listen is empty",
		},
		"an address that is none": {
			[]string{"--enable", "ipfix", "--logs-url", st.server.URL, "--ipfix.listen", "nowhere"},
			"ipfix: --ipfix.listen:",
		},
	} {
		code, stderr := start(t, test.args...).wait(t)
		if code != cli.ExitError || !strings.Contains(stderr, test.says) {
			t.Errorf("%s: exit = %d, want %d and %q:\n%s", name, code, cli.ExitError, test.says, stderr)
		}
	}
}

// unifiConsole is a console holding the devices of testdata, and the
// arguments that point the collector at it.
func unifiConsole(t *testing.T, st *store) []string {
	t.Helper()

	return unifiConsoleBehind(t, st, nil)
}

// unifiConsoleBehind is unifiConsole with front, when it is not nil,
// between the collector and the console: what front does not answer
// itself it hands on.
func unifiConsoleBehind(t *testing.T, st *store, front func(console http.Handler) http.Handler) []string {
	t.Helper()

	// The console's three reports, each from its file.
	held := map[string][]map[string]any{}

	for collection, file := range map[string]string{
		"device": "unifi-devices.json",
		"sta":    "unifi-clients.json",
		"health": "unifi-health.json",
	} {
		data, err := xos.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}

		var docs []map[string]any
		if err := json.Unmarshal(data, &docs); err != nil {
			t.Fatal(err)
		}

		held[collection] = docs
	}

	fake := consoletest.New(held)
	t.Cleanup(fake.Close)

	reached := fake.Server
	if front != nil {
		reached = httptest.NewTLSServer(front(fake.Config.Handler))
		t.Cleanup(reached.Close)
	}

	pin := sha256.Sum256(reached.Certificate().Raw)

	return []string{
		"--enable", "unifi",
		"--metrics-url", st.server.URL,
		"--unifi.host", strings.TrimPrefix(reached.URL, "https://"),
		"--unifi.fingerprint", hex.EncodeToString(pin[:]),
		"--unifi.interval", "1h",
	}
}

func TestTheConsolesDevicesReachTheMetricsStore(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", consoletest.APIKey)

	st := newStore(t, 0)

	col := start(t, unifiConsole(t, st)...)
	got := st.next(t)

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	golden := filepath.Join("testdata", "unifi.golden")
	sent := untimed(t, got.body)

	if *update {
		if err := xos.WriteFile(golden, []byte(sent), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	want, err := xos.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}

	if sent != string(want) {
		t.Errorf("the metrics store was sent:\n%s\nwant, from %s:\n%s", sent, golden, want)
	}
}

// TestAFlowIsNamedByWhatTheConsoleKnows runs the console's plugin beside
// the flows': once the console is read, a flow from the address it gives
// the laptop is stored with the laptop's name, and the end the console
// knows nothing of with none.
func TestAFlowIsNamedByWhatTheConsoleKnows(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", consoletest.APIKey)

	st := newStore(t, 0)

	col := start(t, append(unifiConsole(t, st),
		"--enable", "ipfix", "--logs-url", st.server.URL, "--ipfix.listen", anywhere)...)
	address := col.listening(t, "ipfix")

	// The console's series are written after its names are told.
	if got := st.next(t); got.path == "/insert/jsonline" {
		t.Fatalf("the first write is a flow's, before the console was read: %q", got.body)
	}

	got := send(t, st, address, flows())

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	var line map[string]string

	first, _, _ := strings.Cut(got.body, "\n")
	if err := json.Unmarshal([]byte(first), &line); err != nil {
		t.Fatalf("the logs store was sent %q: %v", got.body, err)
	}

	if line["source.address"] != "192.0.2.7" || line["source.name"] != "Laptop" {
		t.Errorf("the source is %q, named %q, want 192.0.2.7, named Laptop, in %q",
			line["source.address"], line["source.name"], first)
	}

	if name, written := line["destination.name"]; written {
		t.Errorf("the destination is named %q, and the console knows nobody there", name)
	}
}

// TestAFirewallLineIsNamedByWhatTheConsoleKnows runs the console's plugin
// beside the syslog one: once the console is read, the gateway's firewall
// line about the address it gives the laptop is stored with the laptop's
// name, and the end the console knows nothing of with none.
func TestAFirewallLineIsNamedByWhatTheConsoleKnows(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", consoletest.APIKey)

	st := newStore(t, 0)

	col := start(t, append(unifiConsole(t, st),
		"--enable", "unifi-syslog", "--logs-url", st.server.URL, "--unifi-syslog.listen", anywhere)...)
	address := col.listening(t, "unifi-syslog")

	// The console's series are written after its names are told.
	if got := st.next(t); got.path == "/insert/jsonline" {
		t.Fatalf("the first write is a line's, before the console was read: %q", got.body)
	}

	got := send(t, st, address, "<13>"+time.Now().UTC().Format(time.Stamp)+
		` Gateway Gateway [LAN_LAN-D-10004] DESCR="Block Visitors to Family" IN=br4 OUT=br2 `+
		"SRC=198.51.100.9 DST=192.0.2.7 LEN=32 PROTO=UDP SPT=3722 DPT=3722 LEN=12 \n")

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	var line map[string]string

	first, _, _ := strings.Cut(got.body, "\n")
	if err := json.Unmarshal([]byte(first), &line); err != nil {
		t.Fatalf("the logs store was sent %q: %v", got.body, err)
	}

	if line["destination.address"] != "192.0.2.7" || line["destination.name"] != "Laptop" {
		t.Errorf("the destination is %q, named %q, want 192.0.2.7, named Laptop, in %q",
			line["destination.address"], line["destination.name"], first)
	}

	if name, written := line["source.name"]; written {
		t.Errorf("the source is named %q, and the console knows nobody there", name)
	}
}

// TestAConsoleThatStopsAnsweringLeavesTheNamesItGave reads the console
// once, then has it refuse: the read that failed is written as down, and
// a flow that comes after it is still named by what the read before it
// said, whose word stands for five intervals.
func TestAConsoleThatStopsAnsweringLeavesTheNamesItGave(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", consoletest.APIKey)

	var (
		metrics = newStore(t, 0)
		logs    = newStore(t, 0)
		// The first read is three requests: the devices, the clients, the health.
		asked atomic.Int64
	)

	const first = 3

	console := unifiConsoleBehind(t, metrics, func(console http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
			if asked.Add(1) > first {
				http.Error(writer, "not now", http.StatusServiceUnavailable)

				return
			}

			console.ServeHTTP(writer, req)
		})
	})

	col := start(t, append(console,
		"--unifi.interval", "1s",
		"--enable", "ipfix", "--logs-url", logs.server.URL, "--ipfix.listen", anywhere)...)
	address := col.listening(t, "ipfix")

	if got := untimed(t, metrics.next(t).body); !strings.Contains(got, "unifi_up{job=\"unifi\"} 1\n") {
		t.Fatalf("the first read was written:\n%s", got)
	}

	if got := untimed(t, metrics.next(t).body); got != "unifi_up{job=\"unifi\"} 0\n" {
		t.Fatalf("the read the console refused was written:\n%s", got)
	}

	got := send(t, logs, address, flows())

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	var line map[string]string

	head, _, _ := strings.Cut(got.body, "\n")
	if err := json.Unmarshal([]byte(head), &line); err != nil {
		t.Fatalf("the logs store was sent %q: %v", got.body, err)
	}

	if line["source.name"] != "Laptop" {
		t.Errorf("after a read that failed the source is named %q, want Laptop, in %q", line["source.name"], head)
	}
}

func TestAConsoleThatRefusesIsWrittenAsDown(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", "not the key")

	st := newStore(t, 0)

	col := start(t, unifiConsole(t, st)...)

	if got := untimed(t, st.next(t).body); got != "unifi_up{job=\"unifi\"} 0\n" {
		t.Errorf("the metrics store was sent:\n%s", got)
	}

	// The collector goes on: a console that refuses is not a reason to stop.
	select {
	case code := <-col.done:
		t.Fatalf("the collector ended, exit %d:\n%s", code, col.stderr.String())
	default:
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

// TestAConsoleReadInPartIsWrittenAsDown: the three reads are one. A
// console that fails any of them is written as not read and nothing
// else, not as a house with no devices, no clients or no verdict.
func TestAConsoleReadInPartIsWrittenAsDown(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", consoletest.APIKey)

	for _, lost := range []string{"/stat/device", "/stat/sta", "/stat/health"} {
		st := newStore(t, 0)

		col := start(t, unifiConsoleBehind(t, st, func(console http.Handler) http.Handler {
			return http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
				if strings.HasSuffix(req.URL.Path, lost) {
					http.Error(writer, "not now", http.StatusServiceUnavailable)

					return
				}

				console.ServeHTTP(writer, req)
			})
		})...)

		if got := untimed(t, st.next(t).body); got != "unifi_up{job=\"unifi\"} 0\n" {
			t.Errorf("without %s the metrics store was sent:\n%s", lost, got)
		}

		if code, stderr := col.stop(t); code != cli.ExitOK {
			t.Fatalf("without %s: exit = %d:\n%s", lost, code, stderr)
		}
	}
}

func TestACertificateThatIsNotThePinnedOneIsWrittenAsDown(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", consoletest.APIKey)

	st := newStore(t, 0)
	args := unifiConsole(t, st)

	for index, arg := range args {
		if arg == "--unifi.fingerprint" {
			args[index+1] = strings.Repeat("00", sha256.Size)
		}
	}

	col := start(t, args...)

	if got := untimed(t, st.next(t).body); got != "unifi_up{job=\"unifi\"} 0\n" {
		t.Errorf("the metrics store was sent:\n%s", got)
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

func TestWhatADeploymentGetsWrongForTheConsole(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", consoletest.APIKey)

	st := newStore(t, 0)
	whole := unifiConsole(t, st)

	// A console answering in the clear: asked anything, the key has left.
	asked := make(chan string, 1)
	plain := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case asked <- r.Header.Get("X-Api-Key"):
		default:
		}
	}))
	t.Cleanup(plain.Close)

	// without is the whole command line less one flag and its value.
	without := func(dropped string) []string {
		var args []string

		for index := 0; index < len(whole); index += 2 {
			if whole[index] != dropped {
				args = append(args, whole[index], whole[index+1])
			}
		}

		return args
	}

	for name, test := range map[string]struct {
		key  string
		args []string
		says string
	}{
		"no metrics store": {consoletest.APIKey, without("--metrics-url"), "unifi: it writes metrics and --metrics-url is empty"},
		"no address":       {consoletest.APIKey, without("--unifi.host"), "unifi: --unifi.host is empty"},
		"an address that is a URL in the clear": {
			consoletest.APIKey, append(without("--unifi.host"), "--unifi.host", plain.URL),
			"unifi: --unifi.host: not a host",
		},
		"an address that is a URL": {
			consoletest.APIKey, append(without("--unifi.host"), "--unifi.host", "https://console.example"),
			"unifi: --unifi.host: not a host",
		},
		"an address with a path": {
			consoletest.APIKey, append(without("--unifi.host"), "--unifi.host", "console.example/proxy"),
			"unifi: --unifi.host: not a host",
		},
		"an address with an account": {
			consoletest.APIKey, append(without("--unifi.host"), "--unifi.host", "someone@console.example"),
			"unifi: --unifi.host: not a host",
		},
		"an address no certificate can be pinned to": {
			consoletest.APIKey, append(without("--unifi.host"), "--unifi.host", "console.example."),
			"unifi: --unifi.host: not a host",
		},
		"no fingerprint": {consoletest.APIKey, without("--unifi.fingerprint"), "unifi: --unifi.fingerprint is empty"},
		"no key":         {"", whole, "unifi: UNIFI_API_KEY is empty"},
		"no interval": {
			consoletest.APIKey, append(without("--unifi.interval"), "--unifi.interval", "0s"),
			"unifi: --unifi.interval is not above zero",
		},
		"a fingerprint that is none": {
			consoletest.APIKey, append(without("--unifi.fingerprint"), "--unifi.fingerprint", "zz"),
			"unifi: --unifi.fingerprint:",
		},
	} {
		t.Setenv("UNIFI_API_KEY", test.key)

		code, stderr := start(t, test.args...).wait(t)
		if code != cli.ExitError || !strings.Contains(stderr, test.says) {
			t.Errorf("%s: exit = %d, want %d and %q:\n%s", name, code, cli.ExitError, test.says, stderr)
		}
	}

	select {
	case got := <-st.writes:
		t.Errorf("a deployment that was refused wrote:\n%s", got.body)
	default:
	}

	select {
	case key := <-asked:
		t.Errorf("an address in the clear was sent a request, with the key %q", key)
	default:
	}
}

// A console that answers in the clear, on the host the collector is given:
// the collector speaks TLS to it, the two never agree, and no request, so
// no key, ever reaches it.
func TestAListenerInTheClearIsNeverSentTheKey(t *testing.T) {
	t.Setenv("UNIFI_API_KEY", consoletest.APIKey)

	st := newStore(t, 0)

	asked := make(chan string, 1)
	plain := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case asked <- r.Header.Get("X-Api-Key"):
		default:
		}
	}))
	t.Cleanup(plain.Close)

	args := unifiConsole(t, st)
	for index, arg := range args {
		if arg == "--unifi.host" {
			args[index+1] = strings.TrimPrefix(plain.URL, "http://")
		}
	}

	col := start(t, args...)

	if got := untimed(t, st.next(t).body); got != "unifi_up{job=\"unifi\"} 0\n" {
		t.Errorf("the metrics store was sent:\n%s", got)
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	select {
	case key := <-asked:
		t.Errorf("a listener in the clear was sent a request, with the key %q", key)
	default:
	}
}

// answer is what the collector said to one request.
type answer struct {
	status int
	body   string
}

// post sends one request to the collector's OTLP port and returns what it
// was answered. A request that was cut is made again: a server may answer
// a large body before it has read it and close, and the sender may see the
// close before the answer. body makes the request's body anew for each try.
func post(t *testing.T, method, address, path, kind, encoding string, body func() io.Reader) answer {
	t.Helper()

	client := &http.Client{Timeout: patience}

	for deadline := time.Now().Add(patience); time.Now().Before(deadline); {
		var sent io.Reader
		if body != nil {
			sent = body()
		}

		request, err := http.NewRequestWithContext(t.Context(), method, "http://"+address+path, sent)
		if err != nil {
			t.Fatal(err)
		}

		if kind != "" {
			request.Header.Set("Content-Type", kind)
		}

		if encoding != "" {
			request.Header.Set("Content-Encoding", encoding)
		}

		response, err := client.Do(request)
		if err != nil {
			time.Sleep(50 * time.Millisecond)

			continue
		}

		said, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}

		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}

		return answer{status: response.StatusCode, body: string(said)}
	}

	t.Fatal("the collector never answered")

	return answer{}
}

// once sends one POST to the collector's OTLP port, which is open, and
// returns what it was answered. Unlike post it fails no test itself, so it
// may be called from a goroutine that is not the test's.
func once(ctx context.Context, address, path, body string) (answer, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+address+path, strings.NewReader(body))
	if err != nil {
		return answer{}, err
	}

	response, err := (&http.Client{Timeout: patience}).Do(request)
	if err != nil {
		return answer{}, err
	}

	defer func() { _ = response.Body.Close() }()

	said, err := io.ReadAll(response.Body)
	if err != nil {
		return answer{}, err
	}

	return answer{status: response.StatusCode, body: string(said)}, nil
}

// text is a body of that text, made anew each time it is asked for.
func text(body string) func() io.Reader {
	return func() io.Reader { return strings.NewReader(body) }
}

func TestOTLPIsPassedOnToTheStoreForItsSignal(t *testing.T) {
	t.Parallel()

	metrics, logs := newStore(t, 0), newStore(t, 0)

	col := start(t,
		"--enable", "otlp",
		"--metrics-url", metrics.server.URL,
		"--logs-url", logs.server.URL,
		"--otlp.listen", anywhere,
	)
	address := col.listening(t, "otlp")

	// Not OTLP at all: the collector does not read what it passes on.
	const payload = "\x0a\x00not a protobuf\xff\x00, and passed on all the same"

	for name, test := range map[string]struct {
		path  string
		store *store
		want  string
	}{
		"metrics": {"/v1/metrics", metrics, "/opentelemetry/v1/metrics"},
		"logs":    {"/v1/logs", logs, "/insert/opentelemetry/v1/logs"},
	} {
		said := post(t, http.MethodPost, address, test.path, "application/x-protobuf", "gzip", text(payload))
		got := test.store.next(t)

		if said.status != http.StatusNoContent {
			t.Errorf("%s: answered %d %q", name, said.status, said.body)
		}

		if got.path != test.want || got.body != payload || got.kind != "application/x-protobuf" ||
			got.encoding != "gzip" {
			t.Errorf("%s: the store was sent %q to %q as %q, %q", name, got.body, got.path, got.kind, got.encoding)
		}
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	// Each store was sent its own signal and nothing else.
	for name, st := range map[string]*store{"metrics": metrics, "logs": logs} {
		select {
		case got := <-st.writes:
			t.Errorf("the %s store was sent more: %q", name, got.path)
		default:
		}
	}
}

func TestWhatAStoreAnswersIsWhatTheSenderHears(t *testing.T) {
	t.Parallel()

	// The store refuses the first request and takes the second.
	st := newStore(t, 1)

	col := start(t, "--enable", "otlp", "--metrics-url", st.server.URL, "--otlp.listen", anywhere)
	address := col.listening(t, "otlp")

	said := post(t, http.MethodPost, address, "/v1/metrics", "application/json", "", text("{}"))
	if said.status != http.StatusInternalServerError || !strings.Contains(said.body, "no room") {
		t.Errorf("a refusal was passed back as %d %q", said.status, said.body)
	}

	st.next(t)

	// Nothing is tried again: the sender heard, and what it does is its own.
	select {
	case got := <-st.writes:
		t.Errorf("a refused request was sent again: %q", got.body)
	case <-time.After(200 * time.Millisecond):
	}

	said = post(t, http.MethodPost, address, "/v1/metrics", "application/json", "", text("{}"))
	if said.status != http.StatusNoContent {
		t.Errorf("the next request was answered %d %q", said.status, said.body)
	}

	st.next(t)

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

func TestWhatTheOTLPPortDoesNotTake(t *testing.T) {
	t.Parallel()

	st := newStore(t, 0)

	// A deployment with a metrics store and no logs store.
	col := start(t, "--enable", "otlp", "--metrics-url", st.server.URL, "--otlp.listen", anywhere)
	address := col.listening(t, "otlp")

	// Larger than is passed on, with its length said and without.
	const large = 17 << 20

	hidden := func() io.Reader { return io.MultiReader(strings.NewReader(strings.Repeat("x", large))) }

	for name, test := range map[string]struct {
		method string
		path   string
		body   func() io.Reader
		want   int
	}{
		"a signal with no store":    {http.MethodPost, "/v1/logs", text("x"), http.StatusNotFound},
		"a signal nobody stores":    {http.MethodPost, "/v1/traces", text("x"), http.StatusNotFound},
		"another path":              {http.MethodPost, "/api/v1/import/prometheus", text("x"), http.StatusNotFound},
		"a read":                    {http.MethodGet, "/v1/metrics", nil, http.StatusMethodNotAllowed},
		"a body too large":          {http.MethodPost, "/v1/metrics", text(strings.Repeat("x", large)), http.StatusRequestEntityTooLarge},
		"one that hides its length": {http.MethodPost, "/v1/metrics", hidden, http.StatusRequestEntityTooLarge},
	} {
		said := post(t, test.method, address, test.path, "application/x-protobuf", "", test.body)
		if said.status != test.want {
			t.Errorf("%s: answered %d %q, want %d", name, said.status, said.body, test.want)
		}
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	// Of all that, the store saw at most the head of the body that hid its
	// length: a body is passed on as it comes, and cut when it is too long.
	for more := true; more; {
		select {
		case got := <-st.writes:
			if got.path != "/opentelemetry/v1/metrics" || len(got.body) >= large {
				t.Errorf("the store was sent %d bytes to %q", len(got.body), got.path)
			}
		default:
			more = false
		}
	}
}

// gone is the address of a store that is not there. Its port is held to the
// test's end, so that no other test's server answers on it, and whoever
// connects is hung up on before a word.
func gone(t *testing.T) string {
	t.Helper()

	var config net.ListenConfig

	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			_ = conn.Close()
		}
	}()

	return "http://" + listener.Addr().String()
}

func TestAStoreThatIsGoneIsABadGateway(t *testing.T) {
	t.Parallel()

	col := start(t, "--enable", "otlp", "--metrics-url", gone(t), "--otlp.listen", anywhere)
	address := col.listening(t, "otlp")

	said := post(t, http.MethodPost, address, "/v1/metrics", "", "", text("x"))
	if said.status != http.StatusBadGateway {
		t.Errorf("answered %d %q", said.status, said.body)
	}

	// The collector goes on.
	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

// offer is what a client put in its hello: the key exchanges and the
// versions of TLS it will take.
type offer struct {
	exchanges []tls.CurveID
	versions  []uint16
}

// An https store is held to a post-quantum hybrid exchange on TLS 1.3,
// under the system's roots. The stand-in keeps what the collector offers
// it: X25519MLKEM768, which a Go server speaks at its defaults, no curve on
// its own, and no version before 1.3. No root of the system vouches for the
// stand-in, so nothing is sent to it.
func TestAnHTTPSStoreIsOfferedHybridExchangesOnTLS13Alone(t *testing.T) {
	t.Parallel()

	var reached atomic.Int64

	offers := make(chan offer, 1)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached.Add(1)
	}))
	server.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	server.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case offers <- offer{slices.Clone(hello.SupportedCurves), slices.Clone(hello.SupportedVersions)}:
			default:
			}

			return nil, nil //nolint:nilnil // the server's own configuration stands
		},
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	col := start(t, "--enable", "otlp", "--metrics-url", server.URL, "--otlp.listen", anywhere)
	address := col.listening(t, "otlp")

	said := post(t, http.MethodPost, address, "/v1/metrics", "", "", text("x"))
	if said.status != http.StatusBadGateway {
		t.Errorf("answered %d %q", said.status, said.body)
	}

	select {
	case got := <-offers:
		hybrids := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

		if !slices.Contains(got.exchanges, tls.X25519MLKEM768) {
			t.Errorf("offered %v, without %v", got.exchanges, tls.X25519MLKEM768)
		}

		for _, exchange := range got.exchanges {
			if !slices.Contains(hybrids, exchange) {
				t.Errorf("offered %v, which is no hybrid", exchange)
			}
		}

		if !slices.Equal(got.versions, []uint16{tls.VersionTLS13}) {
			t.Errorf("offered the versions %#x, want TLS 1.3 alone", got.versions)
		}
	default:
		t.Error("the store was never offered a handshake")
	}

	if got := reached.Load(); got != 0 {
		t.Errorf("a store no root vouches for was sent %d requests", got)
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

// answering is a store that answers every request as answer does, and
// counts the requests that reach it.
func answering(t *testing.T, answer http.HandlerFunc) (*httptest.Server, *atomic.Int64) {
	t.Helper()

	var reached atomic.Int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		answer(w, r)
	}))
	t.Cleanup(server.Close)

	return server, &reached
}

func TestABodyThatSaysItIsTooLargeNeverReachesTheStore(t *testing.T) {
	t.Parallel()

	st, reached := answering(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	col := start(t, "--enable", "otlp", "--metrics-url", st.URL, "--otlp.listen", anywhere)
	address := col.listening(t, "otlp")

	const large = 17 << 20

	said := post(t, http.MethodPost, address, "/v1/metrics", "", "", text(strings.Repeat("x", large)))
	if said.status != http.StatusRequestEntityTooLarge {
		t.Errorf("answered %d %q", said.status, said.body)
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}

	// Refused by the length it said, before any of it was passed on.
	if got := reached.Load(); got != 0 {
		t.Errorf("the store was reached %d times", got)
	}
}

func TestAStoresAnswerIsPassedBackCutShort(t *testing.T) {
	t.Parallel()

	const (
		long  = 100 << 10
		bound = 64 << 10
	)

	st, _ := answering(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(bytes.Repeat([]byte("no"), long/2))
	})
	col := start(t, "--enable", "otlp", "--logs-url", st.URL, "--otlp.listen", anywhere)
	address := col.listening(t, "otlp")

	said := post(t, http.MethodPost, address, "/v1/logs", "", "", text("x"))
	if said.status != http.StatusBadRequest || len(said.body) != bound {
		t.Errorf("answered %d with %d bytes of the store's %d, want %d", said.status, len(said.body), long, bound)
	}

	if code, stderr := col.stop(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

func TestARedirectOfTheStoresIsNotFollowed(t *testing.T) {
	t.Parallel()

	elsewhere, asked := answering(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("what is elsewhere"))
	})

	for _, status := range []int{
		http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
	} {
		st, _ := answering(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/secret", status)
		})
		col := start(t, "--enable", "otlp", "--metrics-url", st.URL, "--otlp.listen", anywhere)
		address := col.listening(t, "otlp")

		// The redirect is the store's answer, and the sender hears it as
		// it hears any other.
		said := post(t, http.MethodPost, address, "/v1/metrics", "", "", text("x"))
		if said.status != status || strings.Contains(said.body, "what is elsewhere") {
			t.Errorf("%d: answered %d %q", status, said.status, said.body)
		}

		if code, stderr := col.stop(t); code != cli.ExitOK {
			t.Fatalf("exit = %d:\n%s", code, stderr)
		}
	}

	if got := asked.Load(); got != 0 {
		t.Errorf("the place a redirect named was asked %d times", got)
	}
}

// TestARequestInFlightOutlivesTheStop: the collector's stop does not cut
// a request the store has not answered yet; it waits for it.
func TestARequestInFlightOutlivesTheStop(t *testing.T) {
	t.Parallel()

	var hold atomic.Bool

	arrived, release := make(chan struct{}, 1), make(chan struct{})

	st, _ := answering(t, func(w http.ResponseWriter, _ *http.Request) {
		if hold.Load() {
			arrived <- struct{}{}

			<-release
		}

		w.WriteHeader(http.StatusNoContent)
	})
	col := start(t, "--enable", "otlp", "--metrics-url", st.URL, "--otlp.listen", anywhere)
	address := col.listening(t, "otlp")

	// The port is open.
	if said := post(
		t,
		http.MethodPost,
		address,
		"/v1/metrics",
		"",
		"",
		text("x"),
	); said.status != http.StatusNoContent {
		t.Fatalf("answered %d %q", said.status, said.body)
	}

	hold.Store(true)

	// Sent off the test's own goroutine, so by what fails no test.
	type outcome struct {
		said answer
		err  error
	}

	heard := make(chan outcome, 1)
	ctx := t.Context()

	go func() {
		said, err := once(ctx, address, "/v1/metrics", "x")
		heard <- outcome{said: said, err: err}
	}()

	select {
	case <-arrived:
	case <-time.After(patience):
		t.Fatal("the request never reached the store")
	}

	// The stop, while the store holds the request; then the store's
	// answer, late.
	col.cancel()
	time.Sleep(200 * time.Millisecond)
	close(release)

	select {
	case got := <-heard:
		if got.err != nil || got.said.status != http.StatusNoContent {
			t.Errorf("the request in flight was answered %d %q: %v", got.said.status, got.said.body, got.err)
		}
	case <-time.After(patience):
		t.Fatal("the request in flight was never answered")
	}

	if code, stderr := col.wait(t); code != cli.ExitOK {
		t.Fatalf("exit = %d:\n%s", code, stderr)
	}
}

func TestWhatADeploymentGetsWrongForOTLP(t *testing.T) {
	t.Parallel()

	st := newStore(t, 0)

	for name, test := range map[string]struct {
		args []string
		says string
	}{
		"no store":   {[]string{"--enable", "otlp", "--otlp.listen", "127.0.0.1:0"}, "otlp: it relays to the stores"},
		"no address": {[]string{"--enable", "otlp", "--metrics-url", st.server.URL}, "otlp: --otlp.listen is empty"},
		"an address that is none": {
			[]string{"--enable", "otlp", "--metrics-url", st.server.URL, "--otlp.listen", "nowhere"},
			"otlp: --otlp.listen:",
		},
	} {
		code, stderr := start(t, test.args...).wait(t)
		if code != cli.ExitError || !strings.Contains(stderr, test.says) {
			t.Errorf("%s: exit = %d, want %d and %q:\n%s", name, code, cli.ExitError, test.says, stderr)
		}
	}
}
