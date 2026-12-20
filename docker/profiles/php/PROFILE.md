# PHP container

`./src` holds the PHP application or Composer package. The active skill sets the scope, execution rules and
output. Static reviews need no setup.

## Runtime

- PHP 8.6 CLI, Composer, PIE, `phpize` and `php-config` are on PATH. The separate `php-ext` profile provides
  a debug build with sanitizers for native extensions.
- Installed modules include curl, GD, intl, mbstring, XML, ZIP, MySQL, PostgreSQL, SQLite, Redis, MongoDB,
  AMQP, gRPC, Imagick and Protobuf.
- The CLI runs in UTC with assertions disabled (`zend.assertions=0`), PHAR creation enabled
  (`phar.readonly=0`) and no PHP memory limit (`memory_limit=-1`). Record any setting the result depends on.

## Dependencies

When the skill allows execution, install missing tools, packages and extensions as needed.
For Composer dependencies, review `composer.json` and run in the target package directory.
Loading `vendor/autoload.php` can execute code even with plugins and scripts disabled.

```sh
composer install --no-plugins --no-scripts --no-interaction --no-progress
```

Use the committed lock when present. Without one, record the resolved versions.

- Missing extension — check `php --ri NAME`. Use `pie install vendor/package` for a trusted
  extension and retry. PIE needs a writable image and package access.
- Missing generated files — review the required script and run `composer --no-plugins run-script NAME`.
  For a required plugin, allowlist only the reviewed plugin and retry without `--no-plugins`, keeping `--no-scripts`.
- Offline or still blocked — use available dependencies or isolate a dependency-free case where valid.
  Continue source review and record the error and untested paths.

## Evidence

- For a quick probe, use `php -r` without `<?php`. For a saved reproducer, run `php poc.php "$1"` from
  `run.sh` in the skill's reproduction directory. Load the supplied package with
  `require $argv[1] . '/vendor/autoload.php';`
- Call the public API directly for library bugs. For HTTP findings, exercise routing, request parsing and
  middleware through the framework's test client. Record the input, command, observed effect and any
  reliance on dev dependencies.
