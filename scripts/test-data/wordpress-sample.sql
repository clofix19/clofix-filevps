-- WordPress 6.x schema (wp_ prefix) with sample content, for testing managed MySQL.
-- Safe to re-run: tables are dropped and recreated.
SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

DROP TABLE IF EXISTS wp_commentmeta, wp_comments, wp_links, wp_options, wp_postmeta, wp_posts,
  wp_term_relationships, wp_term_taxonomy, wp_termmeta, wp_terms, wp_usermeta, wp_users;

CREATE TABLE wp_users (
  ID bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  user_login varchar(60) NOT NULL DEFAULT '',
  user_pass varchar(255) NOT NULL DEFAULT '',
  user_nicename varchar(50) NOT NULL DEFAULT '',
  user_email varchar(100) NOT NULL DEFAULT '',
  user_url varchar(100) NOT NULL DEFAULT '',
  user_registered datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  user_activation_key varchar(255) NOT NULL DEFAULT '',
  user_status int(11) NOT NULL DEFAULT 0,
  display_name varchar(250) NOT NULL DEFAULT '',
  PRIMARY KEY (ID),
  KEY user_login_key (user_login),
  KEY user_nicename (user_nicename),
  KEY user_email (user_email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_usermeta (
  umeta_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  meta_key varchar(255) DEFAULT NULL,
  meta_value longtext,
  PRIMARY KEY (umeta_id),
  KEY user_id (user_id),
  KEY meta_key (meta_key(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_posts (
  ID bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  post_author bigint(20) unsigned NOT NULL DEFAULT 0,
  post_date datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  post_date_gmt datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  post_content longtext NOT NULL,
  post_title text NOT NULL,
  post_excerpt text NOT NULL,
  post_status varchar(20) NOT NULL DEFAULT 'publish',
  comment_status varchar(20) NOT NULL DEFAULT 'open',
  ping_status varchar(20) NOT NULL DEFAULT 'open',
  post_password varchar(255) NOT NULL DEFAULT '',
  post_name varchar(200) NOT NULL DEFAULT '',
  to_ping text NOT NULL,
  pinged text NOT NULL,
  post_modified datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  post_modified_gmt datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  post_content_filtered longtext NOT NULL,
  post_parent bigint(20) unsigned NOT NULL DEFAULT 0,
  guid varchar(255) NOT NULL DEFAULT '',
  menu_order int(11) NOT NULL DEFAULT 0,
  post_type varchar(20) NOT NULL DEFAULT 'post',
  post_mime_type varchar(100) NOT NULL DEFAULT '',
  comment_count bigint(20) NOT NULL DEFAULT 0,
  PRIMARY KEY (ID),
  KEY post_name (post_name(191)),
  KEY type_status_date (post_type, post_status, post_date, ID),
  KEY post_parent (post_parent),
  KEY post_author (post_author)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_postmeta (
  meta_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  post_id bigint(20) unsigned NOT NULL DEFAULT 0,
  meta_key varchar(255) DEFAULT NULL,
  meta_value longtext,
  PRIMARY KEY (meta_id),
  KEY post_id (post_id),
  KEY meta_key (meta_key(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_comments (
  comment_ID bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  comment_post_ID bigint(20) unsigned NOT NULL DEFAULT 0,
  comment_author tinytext NOT NULL,
  comment_author_email varchar(100) NOT NULL DEFAULT '',
  comment_author_url varchar(200) NOT NULL DEFAULT '',
  comment_author_IP varchar(100) NOT NULL DEFAULT '',
  comment_date datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  comment_date_gmt datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  comment_content text NOT NULL,
  comment_karma int(11) NOT NULL DEFAULT 0,
  comment_approved varchar(20) NOT NULL DEFAULT '1',
  comment_agent varchar(255) NOT NULL DEFAULT '',
  comment_type varchar(20) NOT NULL DEFAULT 'comment',
  comment_parent bigint(20) unsigned NOT NULL DEFAULT 0,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY (comment_ID),
  KEY comment_post_ID (comment_post_ID),
  KEY comment_approved_date_gmt (comment_approved, comment_date_gmt),
  KEY comment_date_gmt (comment_date_gmt),
  KEY comment_parent (comment_parent),
  KEY comment_author_email (comment_author_email(10))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_commentmeta (
  meta_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  comment_id bigint(20) unsigned NOT NULL DEFAULT 0,
  meta_key varchar(255) DEFAULT NULL,
  meta_value longtext,
  PRIMARY KEY (meta_id),
  KEY comment_id (comment_id),
  KEY meta_key (meta_key(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_terms (
  term_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  name varchar(200) NOT NULL DEFAULT '',
  slug varchar(200) NOT NULL DEFAULT '',
  term_group bigint(10) NOT NULL DEFAULT 0,
  PRIMARY KEY (term_id),
  KEY slug (slug(191)),
  KEY name (name(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_termmeta (
  meta_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  term_id bigint(20) unsigned NOT NULL DEFAULT 0,
  meta_key varchar(255) DEFAULT NULL,
  meta_value longtext,
  PRIMARY KEY (meta_id),
  KEY term_id (term_id),
  KEY meta_key (meta_key(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_term_taxonomy (
  term_taxonomy_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  term_id bigint(20) unsigned NOT NULL DEFAULT 0,
  taxonomy varchar(32) NOT NULL DEFAULT '',
  description longtext NOT NULL,
  parent bigint(20) unsigned NOT NULL DEFAULT 0,
  count bigint(20) NOT NULL DEFAULT 0,
  PRIMARY KEY (term_taxonomy_id),
  UNIQUE KEY term_id_taxonomy (term_id, taxonomy),
  KEY taxonomy (taxonomy)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_term_relationships (
  object_id bigint(20) unsigned NOT NULL DEFAULT 0,
  term_taxonomy_id bigint(20) unsigned NOT NULL DEFAULT 0,
  term_order int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (object_id, term_taxonomy_id),
  KEY term_taxonomy_id (term_taxonomy_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_options (
  option_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  option_name varchar(191) NOT NULL DEFAULT '',
  option_value longtext NOT NULL,
  autoload varchar(20) NOT NULL DEFAULT 'yes',
  PRIMARY KEY (option_id),
  UNIQUE KEY option_name (option_name),
  KEY autoload (autoload)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

CREATE TABLE wp_links (
  link_id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  link_url varchar(255) NOT NULL DEFAULT '',
  link_name varchar(255) NOT NULL DEFAULT '',
  link_image varchar(255) NOT NULL DEFAULT '',
  link_target varchar(25) NOT NULL DEFAULT '',
  link_description varchar(255) NOT NULL DEFAULT '',
  link_visible varchar(20) NOT NULL DEFAULT 'Y',
  link_owner bigint(20) unsigned NOT NULL DEFAULT 1,
  link_rating int(11) NOT NULL DEFAULT 0,
  link_updated datetime NOT NULL DEFAULT '0000-00-00 00:00:00',
  link_rel varchar(255) NOT NULL DEFAULT '',
  link_notes mediumtext NOT NULL,
  link_rss varchar(255) NOT NULL DEFAULT '',
  PRIMARY KEY (link_id),
  KEY link_visible (link_visible)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_520_ci;

-- Users. Passwords are placeholder hashes, not real logins.
INSERT INTO wp_users (ID, user_login, user_pass, user_nicename, user_email, user_url, user_registered, display_name) VALUES
 (1, 'admin',  '$wp$2y$10$sampleHashNotARealPasswordAdmin000000000000000000000', 'admin',  'admin@clofix.internal',  'https://wp.clofix.internal', '2026-12-01 09:00:00', 'Site Admin'),
 (2, 'rahim',  '$wp$2y$10$sampleHashNotARealPasswordEditor00000000000000000000', 'rahim',  'rahim@clofix.internal',  '', '2026-12-02 10:15:00', 'Rahim Uddin'),
 (3, 'karima', '$wp$2y$10$sampleHashNotARealPasswordAuthor00000000000000000000', 'karima', 'karima@clofix.internal', '', '2026-12-03 14:30:00', 'Karima Akter');

INSERT INTO wp_usermeta (user_id, meta_key, meta_value) VALUES
 (1, 'nickname', 'admin'), (1, 'first_name', 'Site'), (1, 'last_name', 'Admin'),
 (1, 'wp_capabilities', 'a:1:{s:13:"administrator";b:1;}'), (1, 'wp_user_level', '10'),
 (2, 'nickname', 'rahim'), (2, 'first_name', 'Rahim'), (2, 'last_name', 'Uddin'),
 (2, 'wp_capabilities', 'a:1:{s:6:"editor";b:1;}'), (2, 'wp_user_level', '7'),
 (3, 'nickname', 'karima'), (3, 'first_name', 'Karima'), (3, 'last_name', 'Akter'),
 (3, 'wp_capabilities', 'a:1:{s:6:"author";b:1;}'), (3, 'wp_user_level', '2');

INSERT INTO wp_options (option_name, option_value, autoload) VALUES
 ('siteurl', 'https://wp.clofix.internal', 'yes'),
 ('home', 'https://wp.clofix.internal', 'yes'),
 ('blogname', 'CloFix Test Blog', 'yes'),
 ('blogdescription', 'Sample WordPress data on CloFix managed MySQL', 'yes'),
 ('admin_email', 'admin@clofix.internal', 'yes'),
 ('users_can_register', '0', 'yes'),
 ('default_role', 'subscriber', 'yes'),
 ('timezone_string', 'Asia/Dhaka', 'yes'),
 ('date_format', 'F j, Y', 'yes'),
 ('time_format', 'g:i a', 'yes'),
 ('permalink_structure', '/%postname%/', 'yes'),
 ('posts_per_page', '10', 'yes'),
 ('default_category', '1', 'yes'),
 ('show_on_front', 'posts', 'yes'),
 ('template', 'twentytwentyfive', 'yes'),
 ('stylesheet', 'twentytwentyfive', 'yes'),
 ('active_plugins', 'a:0:{}', 'yes'),
 ('db_version', '58975', 'yes'),
 ('WPLANG', '', 'yes');

-- Categories (1-4) and tags (5-8).
INSERT INTO wp_terms (term_id, name, slug) VALUES
 (1, 'Uncategorized', 'uncategorized'), (2, 'Cloud', 'cloud'), (3, 'Security', 'security'), (4, 'Tutorials', 'tutorials'),
 (5, 'docker', 'docker'), (6, 'kubernetes', 'kubernetes'), (7, 'waf', 'waf'), (8, 'mysql', 'mysql');

INSERT INTO wp_term_taxonomy (term_taxonomy_id, term_id, taxonomy, description, parent, count) VALUES
 (1, 1, 'category', '', 0, 1), (2, 2, 'category', 'Cloud hosting news and guides', 0, 3),
 (3, 3, 'category', 'Web and DNS security', 0, 2), (4, 4, 'category', 'Step-by-step how-tos', 0, 2),
 (5, 5, 'post_tag', '', 0, 2), (6, 6, 'post_tag', '', 0, 1), (7, 7, 'post_tag', '', 0, 2), (8, 8, 'post_tag', '', 0, 2);

INSERT INTO wp_posts (ID, post_author, post_date, post_date_gmt, post_content, post_title, post_excerpt, post_status, comment_status, post_name, to_ping, pinged, post_modified, post_modified_gmt, post_content_filtered, post_parent, guid, menu_order, post_type, comment_count) VALUES
 (1, 1, '2026-12-01 09:05:00', '2026-12-01 03:05:00', '<!-- wp:paragraph --><p>Welcome to WordPress. This is your first post. Edit or delete it, then start writing!</p><!-- /wp:paragraph -->', 'Hello world!', '', 'publish', 'open', 'hello-world', '', '', '2026-12-01 09:05:00', '2026-12-01 03:05:00', '', 0, 'https://wp.clofix.internal/?p=1', 0, 'post', 1),
 (2, 1, '2026-12-01 09:06:00', '2026-12-01 03:06:00', '<!-- wp:paragraph --><p>This is an example page. It stays in one place and shows up in your site navigation.</p><!-- /wp:paragraph -->', 'Sample Page', '', 'publish', 'closed', 'sample-page', '', '', '2026-12-01 09:06:00', '2026-12-01 03:06:00', '', 0, 'https://wp.clofix.internal/?page_id=2', 0, 'page', 0),
 (3, 1, '2026-12-01 09:07:00', '2026-12-01 03:07:00', '<!-- wp:heading --><h2>Who we are</h2><!-- /wp:heading --><!-- wp:paragraph --><p>Our website address is https://wp.clofix.internal.</p><!-- /wp:paragraph -->', 'Privacy Policy', '', 'draft', 'closed', 'privacy-policy', '', '', '2026-12-01 09:07:00', '2026-12-01 03:07:00', '', 0, 'https://wp.clofix.internal/?page_id=3', 0, 'page', 0),
 (4, 2, '2026-12-04 11:00:00', '2026-12-04 05:00:00', '<!-- wp:paragraph --><p>CloFix runs FileVPS, Docker apps and CKS clusters on the same workers. Here is how to pick the right one.</p><!-- /wp:paragraph -->', 'Choosing between VPS, Docker and Kubernetes', 'A quick guide to the three compute options.', 'publish', 'open', 'vps-docker-kubernetes', '', '', '2026-12-04 11:30:00', '2026-12-04 05:30:00', '', 0, 'https://wp.clofix.internal/?p=4', 0, 'post', 2),
 (5, 3, '2026-12-05 16:20:00', '2026-12-05 10:20:00', '<!-- wp:paragraph --><p>Put your site behind the CloFix WAF to block SQL injection, XSS and bad bots before they reach WordPress.</p><!-- /wp:paragraph -->', 'Protect WordPress with the CloFix WAF', 'Turn on the WAF in two clicks.', 'publish', 'open', 'protect-wordpress-waf', '', '', '2026-12-05 16:20:00', '2026-12-05 10:20:00', '', 0, 'https://wp.clofix.internal/?p=5', 0, 'post', 1),
 (6, 2, '2026-12-07 08:45:00', '2026-12-07 02:45:00', '<!-- wp:paragraph --><p>Create a managed MySQL 8.4 instance, add a database and user, then connect your app over TLS.</p><!-- /wp:paragraph -->', 'Managed MySQL in five minutes', 'Create, connect and back up a database.', 'publish', 'open', 'managed-mysql-five-minutes', '', '', '2026-12-07 09:10:00', '2026-12-07 03:10:00', '', 0, 'https://wp.clofix.internal/?p=6', 0, 'post', 1),
 (7, 3, '2026-12-08 13:00:00', '2026-12-08 07:00:00', '<!-- wp:paragraph --><p>Block malicious domains, rate-limit floods and validate DNSSEC on the CloFix resolver.</p><!-- /wp:paragraph -->', 'DNS security on CloFix', 'Blocklists, rate limits and DNSSEC.', 'publish', 'open', 'dns-security', '', '', '2026-12-08 13:00:00', '2026-12-08 07:00:00', '', 0, 'https://wp.clofix.internal/?p=7', 0, 'post', 0),
 (8, 2, '2026-12-09 10:00:00', '2026-12-09 04:00:00', '<!-- wp:paragraph --><p>Draft: scaling CKS node pools automatically.</p><!-- /wp:paragraph -->', 'Autoscaling CKS node pools', '', 'draft', 'open', 'autoscaling-cks', '', '', '2026-12-09 10:00:00', '2026-12-09 04:00:00', '', 0, 'https://wp.clofix.internal/?p=8', 0, 'post', 0),
 (9, 1, '2026-12-04 11:02:00', '2026-12-04 05:02:00', '', 'clofix-architecture', '', 'inherit', 'open', 'clofix-architecture', '', '', '2026-12-04 11:02:00', '2026-12-04 05:02:00', '', 4, 'https://wp.clofix.internal/wp-content/uploads/2026/12/clofix-architecture.png', 0, 'attachment', 0);

UPDATE wp_posts SET post_mime_type = 'image/png' WHERE ID = 9;

INSERT INTO wp_postmeta (post_id, meta_key, meta_value) VALUES
 (2, '_wp_page_template', 'default'),
 (4, '_thumbnail_id', '9'), (4, '_edit_last', '2'),
 (5, '_edit_last', '3'), (6, '_edit_last', '2'),
 (9, '_wp_attached_file', '2026/12/clofix-architecture.png'),
 (9, '_wp_attachment_image_alt', 'CloFix architecture diagram');

INSERT INTO wp_term_relationships (object_id, term_taxonomy_id) VALUES
 (1, 1),
 (4, 2), (4, 4), (4, 5), (4, 6),
 (5, 3), (5, 7),
 (6, 2), (6, 4), (6, 8),
 (7, 2), (7, 3), (7, 7),
 (8, 5), (8, 8);

INSERT INTO wp_comments (comment_post_ID, comment_author, comment_author_email, comment_author_url, comment_author_IP, comment_date, comment_date_gmt, comment_content, comment_approved, comment_agent, comment_type, comment_parent, user_id) VALUES
 (1, 'A WordPress Commenter', 'wapuu@wordpress.example', 'https://wordpress.org/', '', '2026-12-01 09:05:00', '2026-12-01 03:05:00', 'Hi, this is a comment.', '1', '', 'comment', 0, 0),
 (4, 'Tanvir', 'tanvir@example.com', '', '203.0.113.10', '2026-12-04 15:00:00', '2026-12-04 09:00:00', 'Very helpful comparison, thanks!', '1', 'Mozilla/5.0', 'comment', 0, 0),
 (4, 'Rahim Uddin', 'rahim@clofix.internal', '', '10.231.0.5', '2026-12-04 15:20:00', '2026-12-04 09:20:00', 'Glad it helped. A Kubernetes follow-up is coming.', '1', 'Mozilla/5.0', 'comment', 2, 2),
 (5, 'Nusrat', 'nusrat@example.com', '', '198.51.100.7', '2026-12-06 09:10:00', '2026-12-06 03:10:00', 'Does the WAF work with WooCommerce?', '0', 'Mozilla/5.0', 'comment', 0, 0),
 (6, 'spam-bot', 'buy@cheap.example', 'http://cheap.example', '192.0.2.66', '2026-12-07 12:00:00', '2026-12-07 06:00:00', 'Cheap pills here', 'spam', 'curl/8.0', 'comment', 0, 0);

INSERT INTO wp_links (link_url, link_name, link_description, link_notes) VALUES
 ('https://wordpress.org/', 'WordPress', 'Code is poetry', ''),
 ('https://wp.clofix.internal/', 'CloFix Blog', 'This site', '');

SET FOREIGN_KEY_CHECKS = 1;
