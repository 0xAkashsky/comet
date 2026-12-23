<?php
function db() {
    static $link = null;
    if ($link === null) {
        $link = mysqli_connect(getenv('DB_HOST'), getenv('DB_USER'), getenv('DB_PASS'), 'legacy');
    }
    return $link;
}
