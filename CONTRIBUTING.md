# Contributing

Bug reports, macOS compatibility results, protocol corrections, and focused
pull requests are welcome.

Before submitting a change:

1. Run `make check`.
2. Keep the normal scan path conservative. Experimental protocol commands
   belong in isolated tools and must never run automatically.
3. Do not commit vendor binaries, firmware, manuals, packet captures containing
   personal data, scanner serial numbers, MAC addresses, or private network
   details.
4. Explain which scanner model, macOS version, architecture, and scan profile
   were tested.

By contributing, you agree that your contribution is licensed under MIT.
