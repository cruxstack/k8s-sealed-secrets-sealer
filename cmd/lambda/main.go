// Command lambda runs the control plane as an AWS Lambda function
// (provided.al2023, built as "bootstrap") behind an API Gateway REST API, an
// HTTP API or a function URL. It serves the same routes as cmd/server, with
// the same configuration; settings given as SSM parameter ARNs are read at
// start. An invocation whose payload is {"sealer": "tick"}, from an
// EventBridge Scheduler schedule, advances reseal schedules and runs instead.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/aws/aws-lambda-go/lambda"

	"github.com/cruxstack/k8s-sealed-secrets-sealer/internal/app"
	"github.com/cruxstack/k8s-sealed-secrets-sealer/internal/config"
)

func main() {
	h, err := setup(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	lambda.Start(h.handle)
}

// setup runs once per Lambda instance, in its init phase.
func setup(ctx context.Context) (*handler, error) {
	cfgs, err := config.LoadControlPlanes(ctx)
	if err != nil {
		return nil, err
	}
	cfg := cfgs[0]
	logger := cfg.Logging.Logger(os.Stdout).With("component", "control-plane", "runtime", "lambda")
	if len(cfgs) == 1 {
		logger = logger.With("env", cfg.EnvName)
	}
	slog.SetDefault(logger)
	cp, err := app.NewControlPlane(ctx, cfgs, logger)
	if err != nil {
		return nil, err
	}
	return &handler{next: cp, tick: cp.Tick, logger: logger}, nil
}
