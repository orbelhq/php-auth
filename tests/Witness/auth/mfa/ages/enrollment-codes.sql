UPDATE mfa_enrollments SET code_expires_at = code_expires_at - INTERVAL '1 hour';
