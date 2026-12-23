<?php
session_start();

function require_login() {
    if (empty($_SESSION['user_id'])) {
        http_response_code(401);
        exit;
    }
}
