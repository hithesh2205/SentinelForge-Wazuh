CREATE DATABASE IF NOT EXISTS sentinelforge;
USE sentinelforge;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(20) DEFAULT 'user'
);

CREATE TABLE IF NOT EXISTS notes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    content TEXT NOT NULL,
    is_private BOOLEAN DEFAULT TRUE,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Insert some dummy data for our lab
INSERT IGNORE INTO users (username, password, role) VALUES ('admin', 'SuperSecretAdminPassword123!', 'admin');
INSERT IGNORE INTO users (username, password, role) VALUES ('alice', 'password123', 'user');
INSERT IGNORE INTO users (username, password, role) VALUES ('bob', 'qwerty', 'user');

INSERT IGNORE INTO notes (user_id, content, is_private) VALUES (1, 'Admin system configuration notes: ensure Wazuh agent is running.', TRUE);
INSERT IGNORE INTO notes (user_id, content, is_private) VALUES (2, 'Alice private note: Do not share.', TRUE);
INSERT IGNORE INTO notes (user_id, content, is_private) VALUES (3, 'Bob private note: Grocery list: milk, eggs.', TRUE);
