<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/functions.php';
startSecureSession('userreg_session');
$csrf = generateCsrfToken();

// pour pré-remplir en cas d'erreur
$old = $_SESSION['old'] ?? [];
$errors = $_SESSION['errors'] ?? [];
unset($_SESSION['old'], $_SESSION['errors']);
?>
<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <title>Inscription utilisateur</title>
</head>
<body>
  <h1>Inscription</h1>

  <?php if (!empty($errors)): ?>
    <div style="color: red;">
      <ul>
      <?php foreach ($errors as $e): ?>
        <li><?= sanitize($e) ?></li>
      <?php endforeach; ?>
      </ul>
    </div>
  <?php endif; ?>

  <form method="post" action="register.php" autocomplete="off" novalidate>
    <input type="hidden" name="csrf_token" value="<?= $csrf ?>">
    <div>
      <label for="username">Nom d’utilisateur</label><br>
      <input id="username" name="username" required value="<?= isset($old['username']) ? sanitize($old['username']) : '' ?>">
    </div>
    <div>
      <label for="email">E-mail</label><br>
      <input id="email" name="email" type="email" required value="<?= isset($old['email']) ? sanitize($old['email']) : '' ?>">
    </div>
    <div>
      <label for="password">Mot de passe</label><br>
      <input id="password" name="password" type="password" required>
    </div>
    <div>
      <button type="submit">S’inscrire</button>
    </div>
  </form>
</body>
</html>