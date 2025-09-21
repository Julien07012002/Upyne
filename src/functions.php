<?php
declare(strict_types=1);


function startSecureSession(string $name = 'app_session'): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_name($name);
        session_start([
            'cookie_httponly' => true,
            'cookie_samesite' => 'Lax',
            'cookie_secure' => true, 
        ]);
    }
}

function generateCsrfToken(): string
{
    startSecureSession();
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function validateCsrfToken(?string $token): bool
{
    startSecureSession();
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], (string)$token);
}

function sanitize(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function validateRegistrationData(array $data): array
{
    $errors = [];
    //verif du username
    $username = trim($data['username'] ?? '');
    if ($username === '') {
        $errors['username'] = 'Le nom d’utilisateur est requis.';
    } elseif (mb_strlen($username) < 3 || mb_strlen($username) > 50) {
        $errors['username'] = 'Le nom d’utilisateur doit contenir entre 3 et 50 caractères.';
    } elseif (!preg_match('/^[a-zA-Z0-9_\-]+$/u', $username)) {
        $errors['username'] = 'Caractères autorisés : lettres, chiffres, _ et -.';
    }

    //verif de l'email
    $email = trim($data['email'] ?? '');
    if ($email === '') {
        $errors['email'] = 'L’email est requis.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors['email'] = 'Email invalide.';
    }

    //verif du mot de passe
    $password = $data['password'] ?? '';
    if ($password === '') {
        $errors['password'] = 'Le mot de passe est requis.';
    } elseif (mb_strlen($password) < 8) {
        $errors['password'] = 'Le mot de passe doit contenir au moins 8 caractères.';
    }

    return $errors;
}