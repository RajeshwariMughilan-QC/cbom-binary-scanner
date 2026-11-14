<?php
// auto_prepend_file for trace.sh: Xdebug's tracing path filter matches the file a call is made
// from, so only the fixture's own calls are traced -- not the libraries calling themselves (nor
// phpseclib's big-integer arithmetic underneath, which is millions of calls).
xdebug_set_filter(XDEBUG_FILTER_TRACING, XDEBUG_PATH_INCLUDE, [__DIR__ . '/app/main.php']);
