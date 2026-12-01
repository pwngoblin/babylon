-- VendorsForProduct looks vendors up by product alone. The only index is (vendor, product), so every such lookup
-- scanned all 2.9 million entries (0.10 s warm on a real database). One-time build, about 100 MB.
CREATE INDEX IF NOT EXISTS idx_cpe_product ON cpe_match(product, vendor);
