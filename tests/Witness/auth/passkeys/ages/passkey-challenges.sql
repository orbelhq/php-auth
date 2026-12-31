UPDATE passkey_challenges SET expires_at = expires_at - INTERVAL '1 minute';
