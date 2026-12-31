UPDATE pending_sign_ins SET expires_at = expires_at - INTERVAL '1 minute';
