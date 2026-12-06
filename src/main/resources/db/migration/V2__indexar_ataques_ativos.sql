create index ix_ataques_ativos_data on ataques_ciberneticos (data_hora desc, id desc)
where excluido_em is null;

create index ix_ataques_ativos_tipo on ataques_ciberneticos (tipo_ataque)
where excluido_em is null;
