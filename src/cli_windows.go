//go:build windows

package main

func maybeRunNonWindowsCLI(_ []string) (bool, int) {
	return false, 0
}
