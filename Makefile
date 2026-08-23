.PHONY: test check binary package clean

test:
	python3 -m unittest discover -s tests -p 'test_*.py'

check:
	./scripts/check-release.sh

binary:
	./scripts/build-binary.sh

package: binary
	./scripts/build-pkg.sh

clean:
	rm -rf build dist sp1130n-escl.spec
