# PHP extension container

`./src` holds the extension under review. The active skill sets the scope, execution rules and output.
Static reviews need no build.

## Runtime

- PHP 8.6 debug CLI with AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan). The matching
  `php`, `phpize` and `php-config` are on PATH under `/usr/local/php/bin`. Composer, GDB and strace are available.
- `/opt/php-src` contains the complete PHP source and build tree for this interpreter. Trace engine behavior
  in `Zend/`, PHP core APIs in `main/` and comparable implementations and regression tests in `ext/`.
  The built CLI is `/opt/php-src/sapi/cli/php`.
- Use GCC and the exported `CFLAGS`, `CXXFLAGS` and `LDFLAGS` for loadable modules. Use Clang for standalone
  libFuzzer targets. `USE_ZEND_ALLOC=0` lets ASan track individual allocations. Leak detection is off.
- CLI settings include `zend.assertions=1`, `phar.readonly=0` and `memory_limit=-1`.

## Build and test

When the skill allows execution, install missing tools and development libraries as needed. Use `apt-get`
if running as root with a writable filesystem. Otherwise install under the workspace (`/tmp` is `noexec`).
If blocked, record the missing dependency and continue source review.

Review the build scripts. In the directory containing `config.m4`, substitute the project's `--enable-*`
or `--with-*` option and module filename. Load the local build directly.

```sh
set -e
phpize
./configure --enable-example
make -j"$(nproc)"
so="$PWD/modules/example.so"
```

- Run a project test with `make test TESTS=tests/case.phpt` from the extension directory.
- For a standalone test, copy `/opt/php-src/run-tests.php` into a writable test directory alongside
  the test and its fixtures. Run `php run-tests.php -d "extension=$so" case.phpt` there.
- From the skill's reproduction directory, run `php -d "extension=$so" poc.php`. Use `zend_extension=` for
  Zend extensions. In a saved `run.sh`, derive `so` from the supplied checkout path.

## Evidence

Establish reachability from PHP userland. Show the public PHP calls, inputs and state required to reach
the native fault. Trace the input past argument parsing and validation. A C harness crash alone leaves
userland reachability unproven.

For runtime findings, reproduce with PHP or a `.phpt` test. Use `hex2bin()` for binary inputs. Include the
commands, observed effect and relevant sanitizer frames. Claim remote impact only when an external caller
can control the triggering input through a demonstrated application path.
