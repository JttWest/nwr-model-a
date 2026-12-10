package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgclient"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
	"github.com/JttWest/nwr-model-a/internal/wire"
)

// Benchmarks print their environment first and verify a checksum per
// workload (the fastest bench returns zero rows). Durability numbers are
// only meaningful with the filesystem and fsync probe beside them; audit
// sync mode is stated because audited reads are the design's known cost.

type benchResult struct {
	name      string
	ops       int
	total     time.Duration
	durations []time.Duration
	note      string
}

func (r benchResult) line() string {
	opsPerSec := float64(r.ops) / r.total.Seconds()
	p50, p99 := "-", "-"
	if len(r.durations) > 0 {
		sorted := slices.Clone(r.durations)
		slices.Sort(sorted)
		p50 = sorted[len(sorted)/2].Round(time.Microsecond).String()
		p99 = sorted[min(len(sorted)-1, len(sorted)*99/100)].Round(time.Microsecond).String()
	}
	return fmt.Sprintf("| %s | %d | %s | %.0f/s | %s | %s | %s |",
		r.name, r.ops, r.total.Round(time.Millisecond), opsPerSec, p50, p99, r.note)
}

type bencher struct {
	db    *engine.DB
	dir   string
	rows  int
	admin *engine.Session
	app   *engine.Session
	alice *engine.Session
}

func (b *bencher) exec(s *engine.Session, src string) *engine.Result {
	stmts, err := sql.ParseAll(src)
	if err != nil {
		panic(err)
	}
	var last *engine.Result
	for _, stmt := range stmts {
		res, err := s.Exec(context.Background(), stmt, nil)
		if err != nil {
			panic(fmt.Sprintf("%q: %v", src[:min(80, len(src))], err))
		}
		last = res
	}
	if err := s.EndCycle(context.Background()); err != nil {
		panic(err)
	}
	return last
}

func fsyncProbe(dir string) time.Duration {
	os.MkdirAll(dir, 0o700)
	path := filepath.Join(dir, ".fsync-probe")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		panic(fmt.Sprintf("fsync probe: %v", err))
	}
	defer os.Remove(path)
	defer f.Close()
	var durations []time.Duration
	for range 30 {
		f.Write(make([]byte, 512))
		start := time.Now()
		f.Sync()
		durations = append(durations, time.Since(start))
	}
	slices.Sort(durations)
	return durations[len(durations)/2]
}

func fsType(dir string) string {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return "unknown"
	}
	abs, _ := filepath.Abs(dir)
	best, bestLen := "unknown", 0
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.HasPrefix(abs, fields[1]) && len(fields[1]) > bestLen {
			best, bestLen = fields[2], len(fields[1])
		}
	}
	return best
}

func cmdBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	rows := fs.Int("rows", 200000, "rows to load")
	dir := fs.String("dir", "", "data directory (default: temp under /tmp)")
	auditSync := fs.String("audit-sync", "always", "always or interval")
	walSync := fs.String("wal-sync", "on", "on or off")
	keep := fs.Bool("keep", false, "keep the data directory")
	cpuProfile := fs.String("cpuprofile", "", "write CPU profile")
	fs.Parse(args)
	if *auditSync != "always" && *auditSync != "interval" {
		return fmt.Errorf("--audit-sync must be always or interval")
	}
	if *walSync != "on" && *walSync != "off" {
		return fmt.Errorf("--wal-sync must be on or off")
	}
	if *cpuProfile != "" {
		f, err := os.Create(*cpuProfile)
		if err != nil {
			return err
		}
		pprof.StartCPUProfile(f)
		defer pprof.StopCPUProfile()
	}
	if *dir == "" {
		d, err := os.MkdirTemp("/tmp", "privdb-bench-")
		if err != nil {
			return err
		}
		*dir = filepath.Join(d, "db")
		if !*keep {
			defer os.RemoveAll(d)
		}
	}
	fmt.Printf("environment: %s, %d CPUs, fs=%s, raw fsync p50=%s, rows=%d, audit-sync=%s, wal-sync=%s, dir=%s\n\n",
		runtime.Version(), runtime.NumCPU(), fsType(filepath.Dir(*dir)),
		fsyncProbe(filepath.Dir(*dir)).Round(time.Microsecond), *rows, *auditSync, *walSync, *dir)
	if err := engine.Init(*dir, "admin", "bench-pw", "postgres"); err != nil {
		return err
	}
	opts := engine.Options{
		Logger: slog.New(slog.DiscardHandler), AuditSync: *auditSync,
		NoWALSync: *walSync == "off", MaxRows: 2_000_000,
	}
	db, err := engine.Open(*dir, opts)
	if err != nil {
		return err
	}
	b := &bencher{db: db, dir: *dir, rows: *rows}
	results, err := b.run(opts)
	if err != nil {
		return err
	}
	fmt.Println("| workload | ops | total | rate | p50 | p99 | note |")
	fmt.Println("|---|---:|---:|---:|---:|---:|---|")
	for _, r := range results {
		fmt.Println(r.line())
	}
	return nil
}

func (b *bencher) session(user string) *engine.Session {
	id, _, _, _ := b.db.PrincipalByName(user)
	return b.db.NewSession(id, nil)
}

func (b *bencher) run(opts engine.Options) ([]benchResult, error) {
	b.admin = b.session("admin")
	b.exec(b.admin, "CREATE USER app; CREATE USER alice")
	b.app, b.alice = b.session("app"), b.session("alice")
	b.exec(b.app, `CREATE TABLE items (id bigint PRIMARY KEY, dept text NOT NULL, amount bigint, payload text);
		CREATE INDEX items_dept ON items (dept);
		GRANT SELECT, INSERT ON items TO alice;
		ALTER TABLE items ENABLE ROW LEVEL SECURITY;
		CREATE POLICY eng ON items TO alice USING (dept = 'eng') WITH CHECK (dept = 'eng');
		CREATE POLICY app_all ON items TO app USING (true) WITH CHECK (true)`)
	var results []benchResult
	var err error
	depts := []string{"eng", "ops", "hr", "fin"}

	// Load: 1000-row transactions, SQL parse included.
	start := time.Now()
	for base := 0; base < b.rows; base += 1000 {
		var sb strings.Builder
		sb.WriteString("INSERT INTO items VALUES ")
		for i := base; i < min(base+1000, b.rows); i++ {
			if i > base {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, "(%d,'%s',%d,'payload-%d')", i, depts[i%4], i, i)
		}
		b.exec(b.app, sb.String())
	}
	results = append(results, benchResult{"load batched insert (1000/txn)", b.rows, time.Since(start), nil, "rows, parse included"})
	b.exec(b.app, "ANALYZE items")
	if got := b.exec(b.admin, "SELECT count(*) FROM items").Rows[0][0].I; got != int64(b.rows) {
		return nil, fmt.Errorf("load checksum %d != %d", got, b.rows)
	}

	// Autocommit single-row inserts: one WAL fsync each.
	const singles = 300
	var durations []time.Duration
	start = time.Now()
	for i := range singles {
		opStart := time.Now()
		b.exec(b.app, fmt.Sprintf("INSERT INTO items VALUES (%d,'eng',1,'single')", b.rows+i))
		durations = append(durations, time.Since(opStart))
	}
	results = append(results, benchResult{"autocommit insert", singles, time.Since(start), durations, "1 WAL fsync/commit"})
	if results, err = b.runReplay(results, opts); err != nil {
		return nil, err
	}

	// Prepared point lookups, in-process and wire.
	rng := rand.New(rand.NewPCG(1, 2))
	keys := make([]int64, 5000)
	for i := range keys {
		keys[i] = int64(rng.IntN(b.rows))
	}
	stmt, _ := sql.ParseOne("SELECT amount FROM items WHERE id = $1")
	prep, err := b.admin.Prepare("point", stmt, nil)
	if err != nil {
		return nil, err
	}
	durations = nil
	checksum := int64(0)
	start = time.Now()
	for _, k := range keys {
		opStart := time.Now()
		res, err := b.admin.ExecPrepared(context.Background(), prep, []types.Value{types.Int(k)})
		if err != nil {
			return nil, err
		}
		b.admin.EndCycle(context.Background())
		durations = append(durations, time.Since(opStart))
		checksum += res.Rows[0][0].I
	}
	var wantChecksum int64
	for _, k := range keys {
		wantChecksum += k // amount = id for loaded rows
	}
	if checksum != wantChecksum {
		return nil, fmt.Errorf("point lookup checksum %d != %d", checksum, wantChecksum)
	}
	auditNote := "1 audit fsync/read (grouped)"
	if opts.AuditSync == "interval" {
		auditNote = "audit buffered (interval)"
	}
	results = append(results, benchResult{"point lookup prepared (in-process)", len(keys), time.Since(start), durations, auditNote})

	server := wire.NewServer(b.db, wire.Options{Addr: "127.0.0.1:0", Auth: "trust", Logger: slog.New(slog.DiscardHandler)})
	if err := server.Listen(); err != nil {
		return nil, err
	}
	go server.Serve()
	client, err := pgclient.Dial(server.Addr().String(), "admin", "", "postgres")
	if err != nil {
		return nil, err
	}
	if err := client.Prepare("point", "SELECT amount FROM items WHERE id = $1", nil); err != nil {
		return nil, err
	}
	durations = nil
	start = time.Now()
	for _, k := range keys[:2000] {
		opStart := time.Now()
		client.Bind("", "point", []*string{pgclient.Str(fmt.Sprint(k))})
		res, err := client.Execute("", 0)
		if err != nil {
			return nil, err
		}
		if len(res.Rows) != 1 || string(res.Rows[0][0]) != fmt.Sprint(k) {
			return nil, fmt.Errorf("wire point lookup wrong row for %d", k)
		}
		durations = append(durations, time.Since(opStart))
	}
	results = append(results, benchResult{"point lookup prepared (wire)", 2000, time.Since(start), durations, "loopback, closed-loop, " + auditNote})
	client.Close()
	server.Close()
	return b.runScans(results, opts)
}

func (b *bencher) runScans(results []benchResult, opts engine.Options) ([]benchResult, error) {
	// Sequential filter scan (index disabled) and index range.
	b.exec(b.admin, "SET enable_indexscan = off")
	start := time.Now()
	const scans = 20
	var n int64
	for range scans {
		n = b.exec(b.admin, "SELECT count(*) FROM items WHERE amount >= 0").Rows[0][0].I
	}
	results = append(results, benchResult{"seq scan count", scans * (b.rows + 300), time.Since(start), nil,
		fmt.Sprintf("rows scanned, count %d", n)})
	b.exec(b.admin, "SET enable_indexscan = on")
	start = time.Now()
	for range scans {
		n = b.exec(b.admin, "SELECT count(*) FROM items WHERE id >= 1000 AND id < 2000").Rows[0][0].I
	}
	if n != 1000 {
		return nil, fmt.Errorf("index range count %d", n)
	}
	results = append(results, benchResult{"index range 1000 rows", scans, time.Since(start), nil,
		fmt.Sprintf("queries, count %d", n)})

	// Policy overhead, selectivity- and scan-path-matched: both seq-scan,
	// superuser WHERE vs alice policy, identical output.
	b.exec(b.admin, "SET enable_indexscan = off")
	b.exec(b.alice, "SET enable_indexscan = off")
	start = time.Now()
	for range scans {
		n = b.exec(b.admin, "SELECT count(*) FROM items WHERE dept = 'eng'").Rows[0][0].I
	}
	plain := time.Since(start)
	results = append(results, benchResult{"count WHERE dept='eng' (bypass)", scans, plain, nil, fmt.Sprintf("count %d", n)})
	start = time.Now()
	var n2 int64
	for range scans {
		n2 = b.exec(b.alice, "SELECT count(*) FROM items").Rows[0][0].I
	}
	policy := time.Since(start)
	if n != n2 {
		return nil, fmt.Errorf("policy checksum %d != plain %d", n2, n)
	}
	results = append(results, benchResult{"count under row policy", scans, policy, nil,
		fmt.Sprintf("same count, %+.0f%% vs plain", 100*(float64(policy)/float64(plain)-1))})

	b.exec(b.admin, "SET enable_indexscan = on")
	// Concurrent readers, fixed total work.
	for _, workers := range []int{1, 4, 8} {
		const total = 4000
		start = time.Now()
		var wg sync.WaitGroup
		for w := range workers {
			wg.Go(func() {
				s := b.session("admin")
				stmt, _ := sql.ParseOne("SELECT amount FROM items WHERE id = $1")
				prep, err := s.Prepare("p", stmt, nil)
				if err != nil {
					panic(err)
				}
				for i := range total / workers {
					k := int64((w*100000 + i*37) % b.rows)
					res, err := s.ExecPrepared(context.Background(), prep, []types.Value{types.Int(k)})
					if err != nil || len(res.Rows) != 1 || res.Rows[0][0].I != k {
						panic(fmt.Sprintf("concurrent lookup %d: %v", k, err))
					}
					s.EndCycle(context.Background())
				}
			})
		}
		wg.Wait()
		results = append(results, benchResult{fmt.Sprintf("point lookups x%d readers", workers), total, time.Since(start), nil, ""})
	}

	// Concurrent autocommit writers: group commit batches their fsyncs.
	for _, workers := range []int{1, 8} {
		const total = 800
		start = time.Now()
		var wg sync.WaitGroup
		for w := range workers {
			wg.Go(func() {
				s := b.session("app")
				for i := range total / workers {
					b.exec(s, fmt.Sprintf("INSERT INTO items VALUES (%d,'eng',1,'w')",
						b.rows+100000+workers*10000+w*1000+i))
				}
			})
		}
		wg.Wait()
		results = append(results, benchResult{fmt.Sprintf("autocommit inserts x%d writers", workers), total, time.Since(start), nil, "group commit"})
	}
	b.db.Close()
	return results, nil
}

// runReplay checkpoints and replays BEFORE the read benchmarks, so reopen
// numbers measure checkpoint/WAL work, not parsing tens of thousands of
// audited reads (adversarial review: audit.log was 9x the WAL by then).
func (b *bencher) runReplay(results []benchResult, opts engine.Options) ([]benchResult, error) {
	start := time.Now()
	if err := b.db.Checkpoint(); err != nil {
		return nil, err
	}
	checkpointTime := time.Since(start)
	info, _ := os.Stat(filepath.Join(b.dir, "checkpoint.dat"))
	walInfo, _ := os.Stat(filepath.Join(b.dir, "data.wal"))
	results = append(results, benchResult{"checkpoint", 1, checkpointTime, nil,
		fmt.Sprintf("%d MB checkpoint, %d MB WAL", info.Size()>>20, walInfo.Size()>>20)})
	b.db.Close()

	start = time.Now()
	db, err := engine.Open(b.dir, opts)
	if err != nil {
		return nil, err
	}
	b.db = db
	b.admin = b.session("admin")
	if got := b.exec(b.admin, "SELECT count(*) FROM items").Rows[0][0].I; got != int64(b.rows+300) {
		return nil, fmt.Errorf("checkpoint reopen checksum %d", got)
	}
	results = append(results, benchResult{"reopen with checkpoint", 1, time.Since(start), nil, "load-only audit log"})
	db.Close()
	os.Rename(filepath.Join(b.dir, "checkpoint.dat"), filepath.Join(b.dir, "checkpoint.saved"))
	start = time.Now()
	db, err = engine.Open(b.dir, opts)
	if err != nil {
		return nil, err
	}
	replay := time.Since(start)
	b.db = db
	b.admin = b.session("admin")
	if got := b.exec(b.admin, "SELECT count(*) FROM items").Rows[0][0].I; got != int64(b.rows+300) {
		return nil, fmt.Errorf("replay checksum %d", got)
	}
	results = append(results, benchResult{"full WAL replay", b.rows + 300, replay, nil, "rows replayed"})

	b.app, b.alice = b.session("app"), b.session("alice")
	return results, nil
}
