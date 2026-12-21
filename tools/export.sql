-- Read-only export of OPTIC's actor groups for build_data.py. Run with: psql -At -f export.sql > export.json
select json_build_object(
  'names', (
    select json_agg(json_build_object('id', e.entity_id, 'name', e.canonical_name, 'group', c.cluster_entity_id,
      'group_name', c.cluster_name,
      'reports', (select count(distinct m.article_id) from optic.article_entity_mentions m where m.entity_id = e.entity_id)))
    from optic.actor_clusters c join optic.entities e using (entity_id)
    where exists (select 1 from optic.actor_identity_claims k
      where e.entity_id in (k.left_entity_id, k.right_entity_id)
        and ((k.claim_type = 'same_as' and k.decision = 'merged') or k.claim_type in ('overlaps_with', 'distinct_from')))),
  'group_reports', (
    select json_object_agg(g, n) from (
      select c.cluster_entity_id g, count(distinct m.article_id) n
      from optic.actor_clusters c join optic.article_entity_mentions m using (entity_id) group by 1) x),
  'claims', (
    select json_agg(json_build_object('left', k.left_entity_id, 'right', k.right_entity_id, 'type', k.claim_type,
      'source', k.source, 'quote', k.source_quote, 'url', a.source_url, 'title', a.title, 'date', a.publication_date))
    from optic.actor_identity_claims k left join optic.articles a using (article_id)
    where (k.claim_type = 'same_as' and k.decision = 'merged') or k.claim_type in ('overlaps_with', 'distinct_from')));
