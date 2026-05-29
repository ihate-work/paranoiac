CREATE TABLE `audit_log` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`created_at` text DEFAULT (current_timestamp) NOT NULL,
	`wi_id` text NOT NULL,
	`label` text,
	`request_id` text,
	`scope` text NOT NULL,
	`outcome` text NOT NULL,
	`observed_ip` text,
	`detail` text
);
--> statement-breakpoint
CREATE TABLE `pending_requests` (
	`request_id` text PRIMARY KEY NOT NULL,
	`wi_id` text NOT NULL,
	`body` text NOT NULL,
	`mac` text NOT NULL,
	`observed_ip` text,
	`received_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `responses` (
	`request_id` text PRIMARY KEY NOT NULL,
	`wi_id` text NOT NULL,
	`outcome` text NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `wi_registrations` (
	`wi_id` text PRIMARY KEY NOT NULL,
	`label` text NOT NULL,
	`push_subscription` text NOT NULL,
	`pull_token_hash` text NOT NULL,
	`created_at` text DEFAULT (current_timestamp) NOT NULL,
	`revoked_at` text
);
