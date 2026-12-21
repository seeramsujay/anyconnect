.PHONY: test binaries wheel clean

test:
	python3 -m unittest discover -s tests -v

binaries:
	./build.sh

wheel:
	python3 -m pip wheel --no-deps -w dist .

clean:
	rm -rf build dist .build-venv *.egg-info anyconnect/*.so anyconnect/*.c
	find . -name __pycache__ -prune -exec rm -rf {} +
