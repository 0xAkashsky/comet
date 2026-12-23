<?php
require_once __DIR__ . '/../lib/db.php';
require_once __DIR__ . '/../lib/session.php';

require_login();

$tenant = (int) $_SESSION['tenant_id'];
$order = isset($_GET['order']) ? $_GET['order'] : 'created_at';
$sql = "SELECT id, title, created_at FROM reports WHERE tenant_id = $tenant ORDER BY " . $order;
$result = mysqli_query(db(), $sql);

header('Content-Type: application/json');
echo json_encode(mysqli_fetch_all($result, MYSQLI_ASSOC));
