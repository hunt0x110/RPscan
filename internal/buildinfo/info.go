// Package buildinfo holds version metadata injected at build time.
package buildinfo

// Name is the executable name.
const Name = "rpscan"

// Product is the human-readable product name.
const Product = "RPscan"

// Version is the release version.
var Version = "0.3.1"

// Commit is set with -ldflags at release build time.
var Commit = ""

// Tagline is the product tagline.
const Tagline = "Know Your Attack Surface. Validate Your Findings."
