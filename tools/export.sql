-- Read-only export of OPTIC's actor groups for build_data.py. Run with: psql -At -f export.sql > export.json
-- Spellings of one name ("Black Basta", "BlackBasta") become one name here.
with name_of as (
  select c.entity_id, coalesce(k.left_entity_id, c.entity_id) as name_id, c.cluster_entity_id, c.cluster_name
  from optic.actor_clusters c
  left join optic.actor_identity_claims k on k.source = 'spelling' and k.right_entity_id = c.entity_id
), reports as (
  select n.name_id, count(distinct m.article_id) as n
  from name_of n join optic.article_entity_mentions m using (entity_id) group by 1
), claim as (
  select l.name_id as left_id, r.name_id as right_id, k.claim_type, k.source, k.source_quote, k.article_id
  from optic.actor_identity_claims k
  join name_of l on l.entity_id = k.left_entity_id
  join name_of r on r.entity_id = k.right_entity_id
  where l.name_id <> r.name_id
    and ((k.claim_type = 'same_as' and k.decision = 'merged') or k.claim_type in ('overlaps_with', 'distinct_from'))
)
select json_build_object(
  'names', (
    select json_agg(json_build_object('id', n.name_id, 'name', e.canonical_name, 'group', n.cluster_entity_id,
      'group_name', n.cluster_name, 'reports', coalesce(r.n, 0)) order by coalesce(r.n, 0) desc, e.canonical_name)
    from name_of n join optic.entities e using (entity_id) left join reports r using (name_id)
    where n.name_id = n.entity_id and exists (select 1 from claim k where n.name_id in (k.left_id, k.right_id))),
  'group_reports', (
    select json_object_agg(g, n) from (
      select c.cluster_entity_id g, count(distinct m.article_id) n
      from optic.actor_clusters c join optic.article_entity_mentions m using (entity_id) group by 1) x),
  'claims', (
    select json_agg(json_build_object('left', k.left_id, 'right', k.right_id, 'type', k.claim_type,
      'source', k.source, 'quote', k.source_quote, 'url', a.source_url, 'title', a.title, 'date', a.publication_date))
    from claim k left join optic.articles a using (article_id)));
