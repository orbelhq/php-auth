UPDATE id_token_nonces SET expires_at = expires_at - INTERVAL '1 minute';
