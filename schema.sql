-- Run once against the Render PostgreSQL database before deploying this server.
CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY, name VARCHAR(80) NOT NULL,
  email VARCHAR(254) NOT NULL UNIQUE, password_hash TEXT NOT NULL,
  phone VARCHAR(30), city TEXT, state TEXT, country TEXT DEFAULT 'India', address TEXT, role VARCHAR(20) NOT NULL DEFAULT 'user',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS auctions (
  id BIGSERIAL PRIMARY KEY, name VARCHAR(160) NOT NULL,
  category VARCHAR(80) NOT NULL, description TEXT, condition VARCHAR(80),
  brand VARCHAR(160), start_price NUMERIC(14,2) NOT NULL CHECK(start_price > 0),
  current_price NUMERIC(14,2) NOT NULL CHECK(current_price > 0),
  bid_increment NUMERIC(14,2) NOT NULL CHECK(bid_increment > 0),
  seller_id BIGINT NOT NULL REFERENCES users(id),
  status VARCHAR(20) NOT NULL DEFAULT 'upcoming' CHECK(status IN ('upcoming','live','ended','cancelled')),
  start_at TIMESTAMPTZ NOT NULL, end_at TIMESTAMPTZ NOT NULL,
  image TEXT, location TEXT, shipping TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK(end_at > start_at)
);
CREATE TABLE IF NOT EXISTS bids (
  id BIGSERIAL PRIMARY KEY, auction_id BIGINT NOT NULL REFERENCES auctions(id),
  user_id BIGINT NOT NULL REFERENCES users(id), amount NUMERIC(14,2) NOT NULL CHECK(amount > 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS bids_auction_amount_idx ON bids(auction_id, amount DESC, id DESC);
CREATE INDEX IF NOT EXISTS bids_user_idx ON bids(user_id, id DESC);
CREATE TABLE IF NOT EXISTS watchlist (
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  auction_id BIGINT NOT NULL REFERENCES auctions(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY(user_id,auction_id)
);
CREATE TABLE IF NOT EXISTS notifications (
  id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  text TEXT NOT NULL, read_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS orders (
  id BIGSERIAL PRIMARY KEY, auction_id BIGINT NOT NULL REFERENCES auctions(id),
  buyer_id BIGINT NOT NULL REFERENCES users(id), amount NUMERIC(14,2) NOT NULL CHECK(amount > 0),
  status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','paid','failed','refunded')),
  payment_reference TEXT, razorpay_order_id TEXT UNIQUE, razorpay_payment_id TEXT UNIQUE,
  paid_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(auction_id)
);
CREATE TABLE IF NOT EXISTS messages (
  id BIGSERIAL PRIMARY KEY, name TEXT, email TEXT, subject TEXT, message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


-- Admin portal support (safe to run repeatedly).
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_suspended BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS admin_audit_log (
  id BIGSERIAL PRIMARY KEY, admin_user_id BIGINT REFERENCES users(id),
  action VARCHAR(80) NOT NULL, target_type VARCHAR(40), target_id TEXT,
  details JSONB NOT NULL DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS auction_categories (
  id BIGSERIAL PRIMARY KEY, name VARCHAR(80) NOT NULL UNIQUE,
  is_active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO auction_categories(name)
SELECT DISTINCT category FROM auctions WHERE category IS NOT NULL AND BTRIM(category) <> ''
ON CONFLICT (name) DO NOTHING;

ALTER TABLE messages ADD COLUMN IF NOT EXISTS is_read BOOLEAN NOT NULL DEFAULT FALSE;

INSERT INTO auction_categories(name) VALUES
('Electronics'),('Mobiles'),('Computers & Laptops'),('Cameras & Photography'),('Vehicles'),('Motorcycles & Scooters'),('Watches'),('Jewelry'),('Fashion & Accessories'),('Bags & Luggage'),('Art & Paintings'),('Antiques'),('Collectibles'),('Coins & Stamps'),('Books & Media'),('Musical Instruments'),('Sports & Outdoors'),('Toys & Games'),('Gaming'),('Furniture'),('Home Appliances'),('Home & Garden'),('Health & Beauty'),('Baby & Kids'),('Industrial & Tools'),('Office Supplies'),('Real Estate'),('Agriculture & Equipment'),('Memorabilia'),('Other') ON CONFLICT(name) DO NOTHING;
