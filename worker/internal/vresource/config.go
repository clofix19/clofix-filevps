package vresource

import (
	pkg "github.com/clofix/filevps/worker/pkg/vresource"
)

const (
	EnvEnabled     = pkg.EnvEnabled
	ModeBalanced   = pkg.ModeBalanced
	ModeAggressive = pkg.ModeAggressive
	ModeMaxDensity = pkg.ModeMaxDensity
)

func Enabled() bool { return pkg.Enabled() }

type PoolConfig = pkg.PoolConfig
type ZRAMConfig = pkg.ZRAMConfig
type OptimizationConfig = pkg.OptimizationConfig
type Config = pkg.Config

func DefaultConfig() Config { return pkg.DefaultConfig() }

func DefaultOptimization() OptimizationConfig { return pkg.DefaultOptimization() }

func ParseConfigJSON(b []byte) (Config, error) { return pkg.ParseConfigJSON(b) }

func ModeIntervalSec(mode string) int { return pkg.ModeIntervalSec(mode) }
