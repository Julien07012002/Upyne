<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/functions.php';
require_once __DIR__ . '/../src/db.php';

startSecureSession('userreg_session');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    exit('Méthode non autorisée');
}

$posted = [
    'username' => $_POST['username'] ?? '',
    'email' => $_POST['email'] ?? '',
    'password' => $_POST['password'] ?? '',
    'csrf_token' => $_POST['csrf_token'] ?? null,
];

// CSRF
if (!validateCsrfToken($posted['csrf_token'])) {
    $_SESSION['errors'] = ['Requête invalide (CSRF).'];
    header('Location: index.php');
    exit;
}

// validation
$errors = validateRegistrationData($posted);
if (!empty($errors)) {
    $_SESSION['errors'] = $errors;
    $_SESSION['old'] = [
        'username' => $posted['username'],
        'email' => $posted['email'],
    ];
    header('Location: index.php');
    exit;
}

// clean inputs
$username = trim($posted['username']);
$email = trim($posted['email']);
$password = $posted['password'];

// hash du mot de passe
$passwordHash = password_hash($password, PASSWORD_DEFAULT);
if ($passwordHash === false) {
    $_SESSION['errors'] = ['Erreur serveur lors du chiffrement du mot de passe.'];
    header('Location: index.php');
    exit;
}

// insertion en base 
$pdo = getPDO();

try {
    $pdo->beginTransaction();

    // vérifier unicité username/email en s'appuyant sur contraintes uniques + gestion d'exception
    $stmt = $pdo->prepare('INSERT INTO users (username, password_hash, email) VALUES (:username, :password_hash, :email)');
    $stmt->execute([
        ':username' => $username,
        ':password_hash' => $passwordHash,
        ':email' => $email,
    ]);

    $pdo->commit();

    // succès
    header('Location: success.php');
    exit;
} catch (PDOException $e) {
    $pdo->rollBack();
    // détecter doublons 
    $msg = $e->getMessage();
    $friendly = 'Erreur lors de l’enregistrement.';

    if ($e->getCode() === '23000') {
        // doublon username/email
        if (stripos($msg, 'username') !== false) {
            $friendly = 'Ce nom d’utilisateur est déjà pris.';
        } elseif (stripos($msg, 'email') !== false) {
            $friendly = 'Cette adresse e-mail est déjà utilisée.';
        } else {
            $friendly = 'Nom d’utilisateur ou e-mail déjà existant.';
        }
    }

    $_SESSION['errors'] = [$friendly];
    $_SESSION['old'] = ['username' => $username, 'email' => $email];
    header('Location: index.php');
    exit;
}