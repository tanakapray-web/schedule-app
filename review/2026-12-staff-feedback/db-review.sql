-- Review candidate only. Apply to an isolated test database first, never directly from this file.
BEGIN;
-- Restore only the existing, scoped attendance RPC, not direct attendance writes.
GRANT EXECUTE ON FUNCTION restoration_private.attendance_cell_set(text,text,text,text,integer,text,text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.app_attendance_cell_set(text,text,text,text,integer,text,text) TO authenticated;

-- Keep deleted schedule records separate from the live/archive sales data.
CREATE TABLE restoration_private.schedule_delete_backup (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 deleted_at timestamptz NOT NULL DEFAULT now(),
 actor uuid NOT NULL,
 record jsonb NOT NULL
);
ALTER TABLE restoration_private.schedule_delete_backup ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON restoration_private.schedule_delete_backup FROM PUBLIC, anon, authenticated;

CREATE FUNCTION restoration_private.schedule_atomic(p_action text,p_input jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path TO '' AS $$
DECLARE
 src public.schedules%ROWTYPE;
 rec public.schedules%ROWTYPE;
 dep public.schedule_depts%ROWTYPE;
 item jsonb;
 records jsonb;
 result_ids jsonb := '[]'::jsonb;
 rid text;
 roster_name text;
BEGIN
 IF p_action NOT IN ('update_multiple','delete_one','preview_series','delete_series') OR p_action IS NULL
 OR jsonb_typeof(p_input) IS DISTINCT FROM 'object'
 OR coalesce(p_input->>'id','')='' OR coalesce(p_input->>'revision','') !~ '^(0|[1-9][0-9]{0,18})$'
 THEN RAISE EXCEPTION 'Invalid request' USING ERRCODE='22023'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(781923,1);
 PERFORM 1 FROM restoration_private.release_state WHERE singleton FOR SHARE;
 PERFORM 1 FROM restoration_private.principals WHERE auth_user_id=auth.uid() FOR SHARE;
 IF NOT restoration_private.subject_active() THEN RAISE EXCEPTION 'Access denied' USING ERRCODE='42501'; END IF;
 -- Serializes against ordinary schedule INSERT/PATCH and captures the entire current series.
 LOCK TABLE public.schedules IN SHARE ROW EXCLUSIVE MODE;
 SELECT * INTO src FROM public.schedules WHERE id=p_input->>'id' FOR UPDATE;
 IF NOT FOUND OR NOT restoration_private.schedule_row_allowed(src.store_id,src.schedule_dept_id,'write')
 THEN RAISE EXCEPTION 'Access denied' USING ERRCODE='42501'; END IF;
 IF src.pray_revision::text IS DISTINCT FROM p_input->>'revision' THEN
 RAISE EXCEPTION 'Schedule changed' USING ERRCODE='PT409'; END IF;
 IF p_action IN ('preview_series','delete_series') THEN
  IF nullif(src.repeat_id,'') IS NULL THEN RAISE EXCEPTION 'No series' USING ERRCODE='22023'; END IF;
  IF EXISTS(SELECT 1 FROM public.schedules s WHERE s.repeat_id=src.repeat_id
   AND (s.schedule_dept_id IS DISTINCT FROM src.schedule_dept_id OR NOT restoration_private.schedule_row_allowed(s.store_id,s.schedule_dept_id,'write')))
  THEN RAISE EXCEPTION 'Series contains inaccessible records' USING ERRCODE='42501'; END IF;
  SELECT jsonb_agg(jsonb_build_object('id',s.id,'revision',s.pray_revision) ORDER BY s.id) INTO records
   FROM public.schedules s WHERE s.repeat_id=src.repeat_id;
  IF p_action='preview_series' THEN RETURN jsonb_build_object('action',p_action,'records',records); END IF;
  IF records IS DISTINCT FROM p_input->'records' THEN RAISE EXCEPTION 'Series changed' USING ERRCODE='PT409'; END IF;
  INSERT INTO restoration_private.schedule_delete_backup(actor,record)
   SELECT auth.uid(),to_jsonb(s) FROM public.schedules s WHERE s.repeat_id=src.repeat_id;
  DELETE FROM public.schedules s WHERE s.repeat_id=src.repeat_id;
  RETURN jsonb_build_object('action',p_action,'count',jsonb_array_length(records));
 ELSIF p_action='delete_one' THEN
  INSERT INTO restoration_private.schedule_delete_backup(actor,record) VALUES(auth.uid(),to_jsonb(src));
  DELETE FROM public.schedules WHERE id=src.id;
  RETURN jsonb_build_object('action',p_action,'count',1);
 END IF;
 IF jsonb_typeof(p_input->'record') IS DISTINCT FROM 'object' OR jsonb_typeof(p_input->'copies') IS DISTINCT FROM 'array'
 OR jsonb_array_length(p_input->'copies') NOT BETWEEN 1 AND 100
 OR p_input->'record'->>'id' IS DISTINCT FROM src.id THEN RAISE EXCEPTION 'Invalid batch' USING ERRCODE='22023'; END IF;
 SELECT * INTO dep FROM public.schedule_depts WHERE id=src.schedule_dept_id FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Department unavailable' USING ERRCODE='42501'; END IF;
 FOR item IN SELECT value FROM jsonb_array_elements(jsonb_build_array(p_input->'record') || (p_input->'copies')) LOOP
  SELECT * INTO rec FROM jsonb_populate_record(NULL::public.schedules,item);
  rid:=rec.id;
  IF rid IS NULL OR rid='' OR result_ids ? rid OR rec.date IS DISTINCT FROM src.date
   OR rec.schedule_dept_id IS DISTINCT FROM src.schedule_dept_id
   OR rec.chief_index IS NULL OR rec.chief_index<0 OR rec.name IS NULL OR btrim(rec.name)=''
   OR jsonb_typeof(rec.staff_names) IS DISTINCT FROM 'array'
   OR NOT restoration_private.schedule_row_allowed(rec.store_id,rec.schedule_dept_id,'write')
   OR (rid=src.id AND rec.repeat_id IS DISTINCT FROM src.repeat_id)
   OR (rid<>src.id AND (rec.repeat_id IS NOT NULL OR EXISTS(SELECT 1 FROM public.schedules WHERE id=rid)))
   THEN RAISE EXCEPTION 'Invalid or unauthorized batch' USING ERRCODE='42501'; END IF;
  -- Match the currently selected chief against the same stable roster as the screen.
  SELECT name INTO roster_name FROM public.schedule_staff
   WHERE store_id=coalesce(nullif(dep.store_id,''),dep.id) AND type='chief'
   ORDER BY coalesce(sort_order,0),id OFFSET rec.chief_index LIMIT 1;
  IF roster_name IS NULL OR roster_name IS DISTINCT FROM rec.chief_name THEN
   RAISE EXCEPTION 'Chief roster changed' USING ERRCODE='PT409'; END IF;
  IF EXISTS(SELECT 1 FROM public.schedules s WHERE s.id<>src.id AND s.date=rec.date
   AND s.schedule_dept_id=rec.schedule_dept_id AND s.chief_index=rec.chief_index
   AND s.name=rec.name AND coalesce(s.start_time,'')=coalesce(rec.start_time,''))
  THEN RAISE EXCEPTION 'Similar schedule already exists; inspect before copying' USING ERRCODE='PT409'; END IF;
  IF rid=src.id THEN
   UPDATE public.schedules SET chief_index=rec.chief_index,chief_name=rec.chief_name,
    store_id=rec.store_id,dept=rec.dept,name=rec.name,start_time=rec.start_time,end_time=rec.end_time,
    note=rec.note,color=rec.color,category=rec.category,route=rec.route,amount=rec.amount,
    schedule_type=rec.schedule_type,staff_names=rec.staff_names WHERE id=src.id;
  ELSE
   INSERT INTO public.schedules(id,date,chief_index,store_id,dept,name,start_time,end_time,note,color,repeat_id,category,route,amount,schedule_type,staff_names,schedule_dept_id,chief_name)
   VALUES(rec.id,rec.date,rec.chief_index,rec.store_id,rec.dept,rec.name,rec.start_time,rec.end_time,rec.note,rec.color,NULL,rec.category,rec.route,rec.amount,rec.schedule_type,rec.staff_names,rec.schedule_dept_id,rec.chief_name);
  END IF;
  result_ids:=result_ids||jsonb_build_array(rid);
 END LOOP;
 RETURN jsonb_build_object('action',p_action,'ids',result_ids);
END $$;
REVOKE ALL ON FUNCTION restoration_private.schedule_atomic(text,jsonb) FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION restoration_private.schedule_atomic(text,jsonb) TO authenticated;
CREATE FUNCTION public.app_schedule_atomic(p_action text,p_input jsonb)
RETURNS jsonb LANGUAGE sql SECURITY INVOKER SET search_path TO '' AS $$
 SELECT restoration_private.schedule_atomic(p_action,p_input);
$$;
REVOKE ALL ON FUNCTION public.app_schedule_atomic(text,jsonb) FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION public.app_schedule_atomic(text,jsonb) TO authenticated;
COMMIT;
