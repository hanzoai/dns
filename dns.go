package main

//go:generate go run directives_generate.go
//go:generate go run owners_generate.go

import (
	_ "github.com/hanzoai/dns/core/plugin" // Plug in Hanzo DNS plugins.
	"github.com/hanzoai/dns/coremain"
)

func main() {
	coremain.Run()
}
