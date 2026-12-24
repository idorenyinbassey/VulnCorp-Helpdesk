<?php
require_once dirname(__FILE__) . '/../includes/auth.php';
require_once dirname(__FILE__) . '/../includes/db.php';
require_role('admin');

$difficulty = get_difficulty($conn);

// Read only the gateway secret's readiness state. This page is protected by
// require_role('admin') above; never display, log, hash, or store the value.
$gateway_password = getenv('VULNCORP_GATEWAY_PASSWORD');
if (!is_string($gateway_password) || $gateway_password === '') {
    $gateway_password = isset($_ENV['VULNCORP_GATEWAY_PASSWORD']) &&
        is_string($_ENV['VULNCORP_GATEWAY_PASSWORD'])
        ? $_ENV['VULNCORP_GATEWAY_PASSWORD']
        : '';
}
if ($gateway_password === '' && isset($_SERVER['VULNCORP_GATEWAY_PASSWORD']) &&
    is_string($_SERVER['VULNCORP_GATEWAY_PASSWORD'])) {
    $gateway_password = $_SERVER['VULNCORP_GATEWAY_PASSWORD'];
}
$gateway_env_ready = strlen((string) $gateway_password) >= 20;
unset($gateway_password);
$res = mysqli_query($conn, "SELECT id, username, role, full_name, email FROM users ORDER BY id");
include dirname(__FILE__) . '/../includes/header.php';
?>
<h2>Admin Panel — Users</h2>
<section style="margin:16px 0;padding:12px;border:1px solid #52647e;border-radius:8px;">
    <h3>Gateway runtime environment check</h3>
    <p>PHP environment variable:
        <strong><?php echo $gateway_env_ready ? 'Available (minimum length met)' : 'Not available or below minimum'; ?></strong>
    </p>
    <p class="small">Diagnostic only. The student gateway remains disabled.</p>
</section>
<table>
<tr><th>ID</th><th>Username</th><th>Role</th><th>Full name</th><th>Email</th><th>View profile</th></tr>
<?php while ($row = mysqli_fetch_assoc($res)): ?>
<tr>
    <td><?php echo (int)$row['id']; ?></td>
    <td><?php echo htmlspecialchars($row['username']); ?></td>
    <td class="role-<?php echo htmlspecialchars($row['role']); ?>"><?php echo htmlspecialchars($row['role']); ?></td>
    <td><?php echo htmlspecialchars($row['full_name']); ?></td>
    <td><?php echo htmlspecialchars($row['email']); ?></td>
    <td><a href="<?php echo app_base(); ?>/user/profile.php?id=<?php echo (int)$row['id']; ?>">view</a></td>
</tr>
<?php endwhile; ?>
</table>

<h3>Modules</h3>
<ul>
    <li><a href="<?php echo app_base(); ?>/admin/create_user.php">Create User</a> — CSRF surface below expert tier</li>
    <li><a href="<?php echo app_base(); ?>/admin/diagnostics.php">Network Diagnostics (ping tool)</a> — command injection surface</li>
    <li><a href="<?php echo app_base(); ?>/admin/settings.php">Difficulty tier</a> — currently <strong><?php echo htmlspecialchars($difficulty); ?></strong></li>
</ul>
<?php include dirname(__FILE__) . '/../includes/footer.php'; ?>
