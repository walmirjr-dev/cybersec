create table usuarios (
    usuario varchar(32) primary key,
    senha_hash varchar(60) not null
);
