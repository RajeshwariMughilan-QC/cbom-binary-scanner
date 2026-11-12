<?php
// Builds app.phar from app/ with PHP's own Phar class (php -d phar.readonly=0 build_phar.php,
// php:8.3-cli): the independent check of the scanner's phar reader. main.php is stored
// gzip-compressed, as `Phar::compressFiles` / per-file compression does.
$phar = new Phar(__DIR__ . "/app.phar", 0, "app.phar");
$phar->buildFromDirectory(__DIR__ . "/app");
$phar["main.php"]->compress(Phar::GZ);
$phar->setStub($phar->createDefaultStub("main.php"));
