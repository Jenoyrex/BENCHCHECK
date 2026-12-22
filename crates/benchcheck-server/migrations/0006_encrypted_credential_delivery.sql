ALTER TABLE pending_machines
ADD COLUMN agent_token_delivery_ciphertext BLOB
CHECK (
    agent_token_delivery_ciphertext IS NULL
    OR typeof(agent_token_delivery_ciphertext) = 'blob'
);
