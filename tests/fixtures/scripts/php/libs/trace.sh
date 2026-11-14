#!/bin/sh
# Runs app/main.php under an Xdebug function trace (computerized format, filtered by
# filter.php) and writes trace.xt, which tests/_internal/scripts/test_php_library_truth.py
# reads. Run in php:8.3-cli with app/vendor installed by the composer:2 image from
# composer.lock.
set -e
pecl install xdebug-3.4.7 >/dev/null 2>&1
docker-php-ext-enable xdebug >/dev/null 2>&1
php -d xdebug.mode=trace -d xdebug.start_with_request=yes -d xdebug.trace_format=1 \
    -d xdebug.use_compression=0 -d xdebug.output_dir=/tmp -d xdebug.trace_output_name=trace \
    -d auto_prepend_file="$PWD/filter.php" app/main.php
cp /tmp/trace.xt trace.xt
