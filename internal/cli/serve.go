package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"time"

	"github.com/kmpoltorak/dns-consistency-checker/internal/config"
	"github.com/kmpoltorak/dns-consistency-checker/internal/output"
	"github.com/kmpoltorak/dns-consistency-checker/internal/web"
)

// serveCheck returns the check behind the web page. It resolves the operator's settings
// once per check, so an edited configuration file needs no restart, and once here, so a
// broken one stops the start.
func serveCheck(in config.Input, getenv func(string) string, log *slog.Logger) (web.Check, *config.Settings, error) {
	resolve := func(host, recordType string) (*config.Settings, error) {
		in := in
		in.Host, in.Type = host, recordType
		return config.Resolve(in, getenv)
	}
	s, err := resolve("example.com", config.DefaultType)
	if err != nil {
		return nil, nil, err
	}
	return func(ctx context.Context, host, recordType string) (output.Document, error) {
		s, err := resolve(host, recordType)
		if err != nil && errorExitCode(err) == ExitConfigError {
			log.Error("configuration no longer loads", "error", err) // may name files, so not for visitors
			err = errors.New("the server's configuration is broken; see its log")
		}
		if err != nil {
			return output.Document{}, err
		}
		rep, meta := check(ctx, s, log)
		return output.NewDocument(&rep, meta), nil
	}, s, nil
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	in := config.Input{Set: map[string]bool{}, DefaultConfigFile: config.DefaultConfigPath(runtime.GOOS, getenv)}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "127.0.0.1:8080", "")
	limit := fs.Int("max-checks", 4, "")
	fs.Var((*multiFlag)(&in.Servers), "server", "")
	fs.StringVar(&in.ServersFile, "servers-file", "", "")
	fs.StringVar(&in.ConfigFile, "config", "", "")
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stdout, serveHelp)
		return ExitConsistent
	case err == nil && fs.NArg() > 0:
		err = fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case err == nil && *limit < 1:
		err = errors.New("--max-checks must be at least 1")
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\nRun '%s help serve' for usage.\n", err, name)
		return ExitInvalidInput
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	run, s, err := serveCheck(in, getenv, log)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return errorExitCode(err)
	}
	fmt.Fprintf(stderr, "listening on %s, %d resolvers\n", *listen, len(s.Resolvers))
	// Resolvers beyond the concurrency limit wait for a free slot, UDP can fall back to TCP.
	rounds := (len(s.Resolvers) + s.Concurrency - 1) / s.Concurrency
	longest := time.Duration(rounds*(s.Retries+1)) * (2*s.Timeout + s.RetryDelay)
	if err := web.Serve(ctx, *listen, web.Handler(run, *limit), longest); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitInternalError
	}
	return ExitConsistent
}
