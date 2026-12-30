-- Rollback review candidate. First revert the schedule frontend to its prior main commit.
BEGIN;
REVOKE EXECUTE ON FUNCTION public.app_schedule_atomic(text,jsonb) FROM authenticated;
REVOKE EXECUTE ON FUNCTION restoration_private.schedule_atomic(text,jsonb) FROM authenticated;
REVOKE EXECUTE ON FUNCTION public.app_attendance_cell_set(text,text,text,text,integer,text,text) FROM authenticated;
REVOKE EXECUTE ON FUNCTION restoration_private.attendance_cell_set(text,text,text,text,integer,text,text) FROM authenticated;
-- Keep schedule_delete_backup intact. Deleted records are recoverable from the backup after reviewed conflict checks.
COMMIT;
