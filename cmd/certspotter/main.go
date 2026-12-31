// Copyright (C) 2016, 2023 Opsmate, Inc.
//
// This Source Code Form is subject to the terms of the Mozilla
// Public License, v. 2.0. If a copy of the MPL was not distributed
// with this file, You can obtain one at http://mozilla.org/MPL/2.0/.
//
// This software is distributed WITHOUT A WARRANTY OF ANY KIND.
// See the Mozilla Public License for details.

package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"software.sslmate.com/src/certspotter/ctclient"
	"software.sslmate.com/src/certspotter/loglist"
	"software.sslmate.com/src/certspotter/monitor"
)

var programName = os.Args[0]
var Version = "unknown"
var Source = "unknown"

const defaultLogList = "https://loglist.certspotter.org/monitor.zip"

func certspotterVersion() (string, string) {
	if buildinfo, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(buildinfo.Main.Version, "v") {
		return strings.TrimPrefix(buildinfo.Main.Version, "v"), buildinfo.Main.Path
	} else {
		return Version, Source
	}
}

func fileExists(filename string) bool {
	_, err := os.Lstat(filename)
	return err == nil
}

// readPublicKeyFile reads a DER or PEM-encoded PKIX public key from filename
// and returns it in DER form.
func readPublicKeyFile(filename string) ([]byte, error) {
	content, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	if _, err := x509.ParsePKIXPublicKey(content); err == nil {
		return content, nil
	}
	block, _ := pem.Decode(content)
	if block == nil {
		return nil, errors.New("not a DER or PEM-encoded public key")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("PEM has type %q instead of \"PUBLIC KEY\"", block.Type)
	}
	if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return nil, err
	}
	return block.Bytes, nil
}

// defaultLogListPubkey returns the public key for verifying the log list at
// the given URL, if it is a signed log list published by SSLMate or Google.
// Otherwise, it returns nil.
func defaultLogListPubkey(url string) []byte {
	if !strings.HasSuffix(url, ".zip") {
		return nil
	}
	switch {
	case strings.HasPrefix(url, "https://loglist.certspotter.org/"):
		return loglist.SSLMatePubkey
	case strings.HasPrefix(url, "https://www.gstatic.com/ct/log_list/"):
		return loglist.ChromePubkey
	default:
		return nil
	}
}

func homedir() string {
	homedir, err := os.UserHomeDir()
	if err != nil {
		panic(fmt.Errorf("unable to determine home directory: %w", err))
	}
	return homedir
}
func userCacheDir() string {
	userCacheDir, err := os.UserCacheDir()
	if err != nil {
		panic(fmt.Errorf("unable to determine user cache directory: %w", err))
	}
	return userCacheDir
}
func startedBySupervisor() bool {
	return os.Getenv("SYSTEMD_EXEC_PID") == strconv.Itoa(os.Getpid())
}
func defaultStateDir() string {
	if envVar := os.Getenv("CERTSPOTTER_STATE_DIR"); envVar != "" {
		return envVar
	} else if envVar := os.Getenv("STATE_DIRECTORY"); envVar != "" && startedBySupervisor() {
		return envVar
	} else {
		return filepath.Join(homedir(), ".certspotter")
	}
}
func defaultConfigDir() string {
	if envVar := os.Getenv("CERTSPOTTER_CONFIG_DIR"); envVar != "" {
		return envVar
	} else if envVar := os.Getenv("CONFIGURATION_DIRECTORY"); envVar != "" && startedBySupervisor() {
		return envVar
	} else {
		return filepath.Join(homedir(), ".certspotter")
	}
}
func defaultCacheDir() string {
	if envVar := os.Getenv("CERTSPOTTER_CACHE_DIR"); envVar != "" {
		return envVar
	} else if envVar := os.Getenv("CACHE_DIRECTORY"); envVar != "" && startedBySupervisor() {
		return envVar
	} else {
		return filepath.Join(userCacheDir(), "certspotter")
	}
}
func defaultWatchListPath() string {
	return filepath.Join(defaultConfigDir(), "watchlist")
}
func defaultWatchListPathIfExists() string {
	if fileExists(defaultWatchListPath()) {
		return defaultWatchListPath()
	} else {
		return ""
	}
}
func defaultScriptDir() string {
	return filepath.Join(defaultConfigDir(), "hooks.d")
}
func defaultEmailFile() string {
	return filepath.Join(defaultConfigDir(), "email_recipients")
}

func simplifyError(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}

	return err
}

func readWatchListFile(filename string) (monitor.WatchList, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, simplifyError(err)
	}
	defer file.Close()
	return monitor.ReadWatchList(file)
}

func readEmailFile(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, simplifyError(err)
	}
	defer file.Close()

	var emails []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		emails = append(emails, line)
	}
	return emails, scanner.Err()
}

func appendFunc(slice *[]string) func(string) error {
	return func(value string) error {
		*slice = append(*slice, value)
		return nil
	}
}

func main() {
	version, source := certspotterVersion()

	ctclient.UserAgent = fmt.Sprintf("certspotter/%s (%s; %s; %s; %s; +https://github.com/SSLMate/certspotter)", version, source, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	loglist.UserAgent = ctclient.UserAgent

	var flags struct {
		email         []string
		healthcheck   time.Duration
		logListPubkey string
		logs          string
		noSave        bool
		script        string
		startAtEnd    bool
		stateDir      string
		stdout        bool
		verbose       bool
		version       bool
		watchlist     string
	}
	flag.Func("email", "Email address to contact when matching certificate is discovered (repeatable)", appendFunc(&flags.email))
	flag.DurationVar(&flags.healthcheck, "healthcheck", 24*time.Hour, "How frequently to perform a health check")
	flag.StringVar(&flags.logListPubkey, "log_list_pubkey", "", "File path to PEM or DER-encoded public key for verifying log list")
	flag.StringVar(&flags.logs, "logs", defaultLogList, "File path or URL of JSON list or signed zip of logs to monitor")
	flag.BoolVar(&flags.noSave, "no_save", false, "Do not save a copy of matching certificates in state directory")
	flag.StringVar(&flags.script, "script", "", "Program to execute when a matching certificate is discovered")
	flag.BoolVar(&flags.startAtEnd, "start_at_end", false, "Start monitoring new logs from the end rather than the beginning (saves considerable bandwidth)")
	flag.StringVar(&flags.stateDir, "state_dir", defaultStateDir(), "Directory for storing log position and discovered certificates")
	flag.BoolVar(&flags.stdout, "stdout", false, "Write matching certificates to stdout")
	flag.BoolVar(&flags.verbose, "verbose", false, "Print detailed information about certspotter's operation to stderr")
	flag.BoolVar(&flags.version, "version", false, "Print version and exit")
	flag.StringVar(&flags.watchlist, "watchlist", defaultWatchListPathIfExists(), "File containing domain names and IP addresses to watch")
	flag.Parse()

	if flags.version {
		fmt.Fprintf(os.Stdout, "certspotter version %s (%s)\n", version, source)
		if flags.verbose {
			if buildinfo, ok := debug.ReadBuildInfo(); ok {
				fmt.Fprint(os.Stdout, buildinfo)
			} else {
				fmt.Fprint(os.Stdout, "build info not available\n")
			}
		}
		os.Exit(0)
	}
	if flags.watchlist == "" {
		fmt.Fprintf(os.Stderr, "%s: watch list not found: please create %s or specify alternative path using -watchlist\n", programName, defaultWatchListPath())
		os.Exit(2)
	}

	fsstate := &monitor.FilesystemState{
		StateDir:  flags.stateDir,
		CacheDir:  defaultCacheDir(),
		SaveCerts: !flags.noSave,
		Script:    flags.script,
		ScriptDir: defaultScriptDir(),
		Email:     flags.email,
		Stdout:    flags.stdout,
	}
	var logListPubkey []byte
	if flags.logListPubkey != "" {
		pubkey, err := readPublicKeyFile(flags.logListPubkey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: error reading log list public key from %q: %s\n", programName, flags.logListPubkey, err)
			os.Exit(1)
		}
		logListPubkey = pubkey
	} else {
		logListPubkey = defaultLogListPubkey(flags.logs)
	}
	config := &monitor.Config{
		LogListSource:       flags.logs,
		LogListPubkey:       logListPubkey,
		State:               fsstate,
		StartAtEnd:          flags.startAtEnd,
		Verbose:             flags.verbose,
		HealthCheckInterval: flags.healthcheck,
	}

	emailFileExists := false
	if emailRecipients, err := readEmailFile(defaultEmailFile()); err == nil {
		emailFileExists = true
		fsstate.Email = append(fsstate.Email, emailRecipients...)
	} else if !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "%s: error reading email recipients file %q: %s\n", programName, defaultEmailFile(), err)
		os.Exit(1)
	}

	if len(fsstate.Email) == 0 && !emailFileExists && fsstate.Script == "" && !fileExists(fsstate.ScriptDir) && fsstate.Stdout == false {
		fmt.Fprintf(os.Stderr, "%s: no notification methods were specified\n", programName)
		fmt.Fprintf(os.Stderr, "Please specify at least one of the following notification methods:\n")
		fmt.Fprintf(os.Stderr, " - Place one or more email addresses in %s (one address per line)\n", defaultEmailFile())
		fmt.Fprintf(os.Stderr, " - Place one or more executable scripts in the %s directory\n", fsstate.ScriptDir)
		fmt.Fprintf(os.Stderr, " - Specify an email address using the -email flag\n")
		fmt.Fprintf(os.Stderr, " - Specify the path to an executable script using the -script flag\n")
		fmt.Fprintf(os.Stderr, " - Specify the -stdout flag\n")
		os.Exit(2)
	}

	if flags.watchlist == "-" {
		watchlist, err := monitor.ReadWatchList(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: error reading watchlist from standard in: %s\n", programName, err)
			os.Exit(1)
		}
		config.WatchList = watchlist
	} else {
		watchlist, err := readWatchListFile(flags.watchlist)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: error reading watchlist from %q: %s\n", programName, flags.watchlist, err)
			os.Exit(1)
		}
		config.WatchList = watchlist
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		ticker := time.NewTicker(24*time.Hour)
		defer ticker.Stop()
		for {
			fsstate.PruneOldErrors()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	if startedBySupervisor() {
		// Prevent any process that we spawn from erroneously writing to our directories
		os.Unsetenv("CACHE_DIRECTORY")
		os.Unsetenv("CONFIGURATION_DIRECTORY")
		os.Unsetenv("STATE_DIRECTORY")
	}

	if err := monitor.Run(ctx, config); ctx.Err() == context.Canceled && errors.Is(err, context.Canceled) {
		if flags.verbose {
			fmt.Fprintf(os.Stderr, "%s: exiting due to SIGINT or SIGTERM\n", programName)
		}
		os.Exit(0)
	} else {
		fmt.Fprintf(os.Stderr, "%s: %s\n", programName, err)
		os.Exit(1)
	}
}
