// Command privdb is the operator and user CLI for the privacy-native,
// PostgreSQL-compatible database in this repository.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgclient"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/wire"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "sql":
		err = cmdSQL(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:], false)
	case "verify":
		err = cmdStatus(os.Args[2:], true)
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "checkpoint":
		err = cmdCheckpoint(os.Args[2:])
	case "backup":
		err = cmdBackup(os.Args[2:])
	case "bundle":
		err = cmdBundle(os.Args[2:])
	case "restore":
		err = cmdRestore(os.Args[2:])
	case "replica":
		err = cmdReplica(os.Args[2:])
	case "bench":
		err = cmdBench(os.Args[2:])
	case "version":
		fmt.Println(engine.VersionString)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "privdb:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `privdb %s — privacy-native PostgreSQL-compatible database

Usage:
  privdb init       --data-dir DIR --admin USER [--db postgres]
  privdb serve      --data-dir DIR [--addr 127.0.0.1:5432] [--auth scram|trust]
  privdb sql        --data-dir DIR --user USER -c "SQL"     (embedded, dir-trusted)
  privdb sql        --addr HOST:PORT --user USER -c "SQL"   (wire, SCRAM)
  privdb status     --data-dir DIR
  privdb verify     --data-dir DIR
  privdb audit      verify|show --data-dir DIR [--limit N]
  privdb checkpoint --data-dir DIR [--truncate-wal]
  privdb backup     --data-dir DIR --to DEST
  privdb bundle     --data-dir DIR --to DEST                (current policy bundle)
  privdb restore    --backup DIR --to DEST (--bundle DIR | --accept-backup-policy) [--target-seq N]
  privdb replica    init --from DIR --to DEST [--manual]
  privdb replica    catchup|promote --data-dir DIR [...]
  privdb bench      [--rows N] [--dir DIR] [...]
  privdb version

Passwords come from $PRIVDB_PASSWORD or --password-file, never argv.
`, engine.Version)
}

func passwordFrom(file string) (string, error) {
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(data), "\r\n"), nil
	}
	if pw := os.Getenv("PRIVDB_PASSWORD"); pw != "" {
		return pw, nil
	}
	return "", fmt.Errorf("set $PRIVDB_PASSWORD or pass --password-file")
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("data-dir", "", "data directory")
	admin := fs.String("admin", "admin", "bootstrap superuser")
	dbName := fs.String("db", "postgres", "database name")
	pwFile := fs.String("password-file", "", "file containing the admin password")
	fs.Parse(args)
	if *dir == "" {
		return fmt.Errorf("--data-dir is required")
	}
	password, err := passwordFrom(*pwFile)
	if err != nil {
		return err
	}
	if err := engine.Init(*dir, *admin, password, *dbName); err != nil {
		return err
	}
	fmt.Printf("initialized %s (database %q, admin %q)\n", *dir, *dbName, *admin)
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := fs.String("data-dir", "", "data directory")
	addr := fs.String("addr", "127.0.0.1:5432", "listen address")
	authMode := fs.String("auth", "scram", "scram or trust")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file")
	tlsKey := fs.String("tls-key", "", "TLS key file")
	walSync := fs.String("wal-sync", "on", "on, or off (commits are NOT durable)")
	auditSync := fs.String("audit-sync", "always", "always or interval")
	maxConns := fs.Int("max-conns", 100, "maximum connections")
	forceTrust := fs.Bool("force-trust-nonloopback", false, "allow trust auth beyond loopback")
	fs.Parse(args)
	if *dir == "" {
		return fmt.Errorf("--data-dir is required")
	}
	if *authMode != "scram" && *authMode != "trust" {
		return fmt.Errorf("--auth must be scram or trust")
	}
	if *authMode == "trust" && !*forceTrust &&
		!strings.HasPrefix(*addr, "127.0.0.1:") && !strings.HasPrefix(*addr, "localhost:") &&
		!strings.HasPrefix(*addr, "[::1]:") {
		return fmt.Errorf("trust auth is loopback-only without --force-trust-nonloopback")
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	db, err := engine.Open(*dir, engine.Options{
		NoWALSync: *walSync == "off", AuditSync: *auditSync, Logger: logger,
	})
	if err != nil {
		return err
	}
	defer db.Close()
	if *walSync == "off" {
		logger.Warn("WAL SYNC IS OFF: acknowledged commits are not durable")
	}
	opts := wire.Options{Addr: *addr, Auth: *authMode, MaxConns: *maxConns, Logger: logger}
	if *tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			return err
		}
		opts.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	server := wire.NewServer(db, opts)
	if err := server.Listen(); err != nil {
		return err
	}
	db.StartReplicaPoller()
	// READY line is the harness contract (crash tests parse the port).
	fmt.Printf("READY %s\n", server.Addr())
	os.Stdout.Sync()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		server.Close()
	}()
	err = server.Serve()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func cmdSQL(args []string) error {
	fs := flag.NewFlagSet("sql", flag.ExitOnError)
	dir := fs.String("data-dir", "", "data directory (embedded)")
	addr := fs.String("addr", "", "server address (wire)")
	user := fs.String("user", "admin", "user")
	dbName := fs.String("db", "postgres", "database")
	command := fs.String("c", "", "SQL to run")
	file := fs.String("f", "", "SQL file to run")
	pwFile := fs.String("password-file", "", "password file (wire)")
	fs.Parse(args)
	src := *command
	if *file != "" {
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		src = string(data)
	}
	if src == "" {
		return fmt.Errorf("pass -c or -f")
	}
	if *addr != "" {
		password, _ := passwordFrom(*pwFile)
		client, err := pgclient.Dial(*addr, *user, password, *dbName)
		if err != nil {
			return err
		}
		defer client.Close()
		results, err := client.Simple(src)
		for _, res := range results {
			printWireResult(res)
		}
		return err
	}
	if *dir == "" {
		return fmt.Errorf("--data-dir or --addr is required")
	}
	// Embedded mode is directory-trusted: whoever can read the data
	// directory can read everything in it, so a password check here would
	// be theater. The wire is the authenticated path.
	db, err := engine.Open(*dir, engine.Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		return err
	}
	defer db.Close()
	id, _, _, ok := db.PrincipalByName(*user)
	if !ok {
		return fmt.Errorf("role %q does not exist", *user)
	}
	session := db.NewSession(id, nil)
	stmts, err := sql.ParseAll(src)
	if err != nil {
		return err
	}
	ctx := context.Background()
	for _, stmt := range stmts {
		if cp, isCopy := stmt.(*sql.Copy); isCopy && !cp.To {
			return fmt.Errorf("COPY FROM STDIN needs the wire path (--addr)")
		}
		res, err := session.Exec(ctx, stmt, nil)
		if err != nil {
			return err
		}
		printEngineResult(res)
	}
	return session.EndCycle(ctx)
}

func printEngineResult(res *engine.Result) {
	for _, n := range res.Notices {
		fmt.Fprintf(os.Stderr, "%s: %s\n", n.Severity, n.Message)
	}
	if res.CopyOut != nil {
		for _, row := range res.Rows {
			parts := make([]string, len(row))
			for i, v := range row {
				if v.IsNull() {
					parts[i] = res.CopyOut.NullText
				} else {
					parts[i] = v.Text()
				}
			}
			fmt.Println(strings.Join(parts, string(res.CopyOut.Delimiter)))
		}
		fmt.Println(res.Tag)
		return
	}
	if res.Fields != nil {
		headers := make([]string, len(res.Fields))
		for i, f := range res.Fields {
			headers[i] = f.Name
		}
		var rows [][]string
		for _, row := range res.Rows {
			parts := make([]string, len(row))
			for i, v := range row {
				if v.IsNull() {
					parts[i] = ""
				} else {
					parts[i] = v.Text()
				}
			}
			rows = append(rows, parts)
		}
		printTable(headers, rows)
		fmt.Printf("(%d rows)\n", len(rows))
	}
	fmt.Println(res.Tag)
}

func printWireResult(res *pgclient.Result) {
	if len(res.CopyData) > 0 {
		os.Stdout.Write(res.CopyData)
	}
	if res.Fields != nil {
		headers := make([]string, len(res.Fields))
		for i, f := range res.Fields {
			headers[i] = f.Name
		}
		var rows [][]string
		for _, row := range res.Rows {
			parts := make([]string, len(row))
			for i, col := range row {
				if col != nil {
					parts[i] = string(col)
				}
			}
			rows = append(rows, parts)
		}
		printTable(headers, rows)
		fmt.Printf("(%d rows)\n", len(rows))
	}
	if res.Tag != "" {
		fmt.Println(res.Tag)
	}
}

func printTable(headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, row := range rows {
		for i, c := range row {
			widths[i] = max(widths[i], len(c))
		}
	}
	line := func(cells []string) {
		parts := make([]string, len(cells))
		for i, c := range cells {
			parts[i] = " " + c + strings.Repeat(" ", widths[i]-len(c)) + " "
		}
		fmt.Println(strings.Join(parts, "|"))
	}
	line(headers)
	seps := make([]string, len(headers))
	for i := range seps {
		seps[i] = strings.Repeat("-", widths[i]+2)
	}
	fmt.Println(strings.Join(seps, "+"))
	for _, row := range rows {
		line(row)
	}
}

func cmdStatus(args []string, verify bool) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dir := fs.String("data-dir", "", "data directory")
	fs.Parse(args)
	if *dir == "" {
		return fmt.Errorf("--data-dir is required")
	}
	st, err := engine.VerifyDirectory(*dir)
	if err != nil {
		return err
	}
	fmt.Printf("cluster: %s\ndatabase: %s\ndata seq: %d\npolicy version: %d\ntables: %d\nwal bytes: %d\n",
		st.ClusterID, st.DBName, st.DataSeq, st.PolicyVer, st.Tables, st.WALBytes)
	if verify {
		fmt.Println("verify: policy chain, WAL chain, audit chain, checkpoint — all valid")
	}
	return nil
}

func cmdAudit(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: privdb audit verify|show --data-dir DIR")
	}
	mode := args[0]
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	dir := fs.String("data-dir", "", "data directory")
	limit := fs.Int("limit", 50, "entries to show")
	fs.Parse(args[1:])
	if *dir == "" {
		return fmt.Errorf("--data-dir is required")
	}
	if mode == "verify" {
		if _, err := engine.VerifyDirectory(*dir); err != nil {
			return err
		}
		fmt.Println("audit chain valid")
		return nil
	}
	db, err := engine.Open(*dir, engine.Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		return err
	}
	defer db.Close()
	entries := db.AuditEntries()
	if len(entries) > *limit {
		entries = entries[len(entries)-*limit:]
	}
	for _, e := range entries {
		fmt.Printf("%d principal=%s(%d) policy=v%d kind=%s tables=%v rows=%d outcome=%s %s%s\n",
			e.TimeUnixMilli, e.Principal, e.PrincipalID, e.PolicyVersion, e.Kind,
			e.Tables, e.Rows, e.Outcome, e.Code,
			map[bool]string{true: " bypass", false: ""}[e.Bypass])
	}
	return nil
}

func cmdCheckpoint(args []string) error {
	fs := flag.NewFlagSet("checkpoint", flag.ExitOnError)
	dir := fs.String("data-dir", "", "data directory")
	truncate := fs.Bool("truncate-wal", false, "truncate WAL to the checkpoint suffix")
	fs.Parse(args)
	if *dir == "" || fs.NArg() > 0 {
		return fmt.Errorf("--data-dir is required and no positional arguments are accepted")
	}
	if *truncate {
		fmt.Fprintln(os.Stderr, "warning: truncating WAL ends PITR before the checkpoint and requires replicas to re-clone")
	}
	db, err := engine.Open(*dir, engine.Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		return err
	}
	defer db.Close()
	if *truncate {
		if err := db.TruncateWAL(); err != nil {
			return err
		}
	} else if err := db.Checkpoint(); err != nil {
		return err
	}
	fmt.Printf("checkpoint at seq %d\n", db.Status().DataSeq)
	return nil
}

func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	dir := fs.String("data-dir", "", "data directory")
	to := fs.String("to", "", "backup destination")
	fs.Parse(args)
	b, err := engine.Backup(*dir, *to)
	if err != nil {
		return err
	}
	fmt.Printf("backup at data seq %d, policy version %d -> %s\n", b.DataSeq, b.PolicyVersion, *to)
	fmt.Println("note: physical backup, unencrypted, includes SCRAM verifiers; protect it like the data directory")
	return nil
}

func cmdBundle(args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ExitOnError)
	dir := fs.String("data-dir", "", "data directory")
	to := fs.String("to", "", "bundle destination")
	fs.Parse(args)
	if err := engine.ExportPolicyBundle(*dir, *to); err != nil {
		return err
	}
	fmt.Printf("policy bundle -> %s\n", *to)
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	backup := fs.String("backup", "", "backup directory")
	to := fs.String("to", "", "new data directory")
	bundle := fs.String("bundle", "", "current policy bundle")
	accept := fs.Bool("accept-backup-policy", false, "trust the backup's policy (fresh machine)")
	target := fs.Uint64("target-seq", 0, "PITR target data seq (0 = all)")
	fs.Parse(args)
	err := engine.Restore(*backup, *to, engine.RestoreOptions{
		BundleDir: *bundle, AcceptBackupPolicy: *accept, TargetSeq: *target,
	})
	if err != nil {
		return err
	}
	fmt.Printf("restored -> %s\n", *to)
	return nil
}

func cmdReplica(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: privdb replica init|catchup|promote ...")
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("replica init", flag.ExitOnError)
		from := fs.String("from", "", "primary data directory")
		to := fs.String("to", "", "replica destination")
		manual := fs.Bool("manual", false, "no background polling")
		fs.Parse(args[1:])
		if err := engine.InitReplica(*from, *to, *manual); err != nil {
			return err
		}
		fmt.Printf("replica -> %s (source %s)\n", *to, *from)
		return nil
	case "catchup":
		fs := flag.NewFlagSet("replica catchup", flag.ExitOnError)
		dir := fs.String("data-dir", "", "replica directory")
		what := fs.String("what", "all", "policy, data, or all")
		fs.Parse(args[1:])
		db, err := engine.Open(*dir, engine.Options{Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			return err
		}
		defer db.Close()
		summary, err := db.ReplicaCatchup(*what)
		fmt.Println(summary)
		return err
	case "promote":
		fs := flag.NewFlagSet("replica promote", flag.ExitOnError)
		dir := fs.String("data-dir", "", "replica directory")
		minPolicy := fs.Uint64("min-policy-version", 0, "fencing token")
		bundle := fs.String("bundle", "", "current policy bundle")
		skipSync := fs.Bool("skip-source-sync", false, "primary unreachable")
		fs.Parse(args[1:])
		db, err := engine.Open(*dir, engine.Options{Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			return err
		}
		defer db.Close()
		if err := db.Promote(engine.PromoteOptions{
			MinPolicyVersion: *minPolicy, BundleDir: *bundle, SkipSourceSync: *skipSync,
			ActorName: "operator",
		}); err != nil {
			return err
		}
		fmt.Printf("promoted %s at data seq %d, policy version %d\n",
			*dir, db.Status().DataSeq, db.Status().PolicyVer)
		return nil
	}
	return fmt.Errorf("usage: privdb replica init|catchup|promote ...")
}
