// A module of its own, so that the watcher and the server need nothing but Go.
module github.com/miteshpant/trickdrill/cmd/trickdrill-shield

go 1.26.0

require (
	github.com/miteshpant/rewrap v0.9.5
	github.com/miteshpant/trickdrill v0.0.0
)

replace github.com/miteshpant/trickdrill => ../..
