CREATE TABLE `audit_log` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`created_at` text DEFAULT (current_timestamp) NOT NULL,
	`consumer_id` text NOT NULL,
	`label` text,
	`request_id` text,
	`scope` text NOT NULL,
	`outcome` text NOT NULL,
	`observed_ip` text,
	`detail` text
);
--> statement-breakpoint
CREATE TABLE `consumer_registrations` (
	`consumer_id` text PRIMARY KEY NOT NULL,
	`provider_id` text NOT NULL,
	`label` text NOT NULL,
	`created_at` text DEFAULT (current_timestamp) NOT NULL,
	`revoked_at` text
);
--> statement-breakpoint
CREATE TABLE `enrollments` (
	`enroll_id` text PRIMARY KEY NOT NULL,
	`provider_id` text NOT NULL,
	`label` text NOT NULL,
	`public_key` text NOT NULL,
	`observed_ip` text,
	`received_at` integer NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`consumer_id` text,
	`confirm` text
);
--> statement-breakpoint
CREATE TABLE `pending_requests` (
	`request_id` text PRIMARY KEY NOT NULL,
	`consumer_id` text NOT NULL,
	`body` text NOT NULL,
	`mac` text NOT NULL,
	`observed_ip` text,
	`received_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `providers` (
	`provider_id` text PRIMARY KEY NOT NULL,
	`public_key` text NOT NULL,
	`push_subscription` text,
	`pull_token_hash` text NOT NULL,
	`created_at` text DEFAULT (current_timestamp) NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `providers_pull_token_hash_unique` ON `providers` (`pull_token_hash`);--> statement-breakpoint
CREATE TABLE `responses` (
	`request_id` text PRIMARY KEY NOT NULL,
	`consumer_id` text NOT NULL,
	`outcome` text NOT NULL,
	`created_at` integer NOT NULL
);
