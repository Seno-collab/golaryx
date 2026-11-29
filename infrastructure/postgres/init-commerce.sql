\getenv commerce_password COMMERCE_DB_PASSWORD

CREATE ROLE commerce LOGIN PASSWORD :'commerce_password';
GRANT CONNECT ON DATABASE commerce TO commerce;
GRANT USAGE, CREATE ON SCHEMA public TO commerce;
