CREATE TABLE IF NOT EXISTS entries (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, phone varchar(13) NOT NULL, name text NOT NULL, source text NOT NULL, published boolean NOT NULL DEFAULT false, UNIQUE(phone,name));
CREATE INDEX IF NOT EXISTS phone_idx ON entries(phone) WHERE published;
CREATE INDEX IF NOT EXISTS name_idx ON entries(name) WHERE published;
CREATE TABLE IF NOT EXISTS reports (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, phone varchar(13) NOT NULL, reason text NOT NULL, created_at timestamptz DEFAULT now());
