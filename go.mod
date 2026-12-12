module software.sslmate.com/src/certspotter

go 1.26.0

require (
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	golang.org/x/sync v0.25.0
	golang.org/x/time v0.15.0
)

require golang.org/x/text v0.45.0 // indirect

retract v0.19.0 // Contains serious bugs.
