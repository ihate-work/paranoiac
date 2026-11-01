ALTER TABLE `providers` ADD `listed` integer DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE `providers` ADD `name` text;--> statement-breakpoint
ALTER TABLE `providers` ADD `kinds` text;