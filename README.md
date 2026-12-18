# proxy-hpc

## Estrutura

| Diretório | O que é |
|---|---|
| `SATOSA/` | Proxy de identidade SAML/OIDC. A configuração fica em `SATOSA/configs/`. |
| `cuidapp/` | API que gera e guarda o identificador persistente do usuário (CUID). |
| `satosa-oidc-frontend/` | Frontend OIDC do Core AAI usado pelo SATOSA. |
| `satosa-micro_services/` | Plugins do Core AAI para o SATOSA (inclui o plugin CUID). |
| `pysaml2/` | Fork GÉANT da biblioteca SAML usada pelo SATOSA. |
| `idpy-oidc/` | Fork GÉANT da biblioteca OIDC usada pelo `satosa-oidc-frontend`. |
| `deploy/` | Arquivos do Docker: imagem e script de inicialização do SATOSA, configuração do nginx e criação do banco do frontend OIDC. |

## Como rodar

Antes, suba o [perun-hpc](../perun-hpc), que cria a rede `hpc-edge` e a conta de API `satosa`, e rode
`python3 tools/perun_setup.py` nele para obter o `PERUN_VO_ID`.

```sh
docker network create hpc-edge   # só se o perun-hpc ainda não a criou
cp .env.example .env             # preencha os valores, inclusive PERUN_*
docker compose up -d --build
```

Parar:

```sh
docker compose down
```

## Fluxo de autorregistro com o Perun

A configuração em `SATOSA/configs/` veio do repositório de referência `config-hpc-satosa`, onde o fluxo foi
testado (ver `docs/fluxo-com-perun.pdf`): no primeiro login o SATOSA cria a conta no Perun e, se a pessoa
não for membro da VO exigida pelo serviço, a manda ao formulário do Perun Registrar.

Plugins, na ordem de `proxy_conf.yaml`:

| Plugin | O que faz |
|---|---|
| `metainfo` / `metainfo-issuer` | Guardam o nome do serviço e do IdP; o `access-per-vo` usa. |
| `source-idp-entityid` | Grava o entityID do IdP de origem em `sourceIdPEntityID`, que o SP do Perun usa como ExtSource. |
| `cuid` | Obtém o CUID no cuidapp. Sai como `sub` (OIDC) e `voPersonID` (SAML). |
| `accounts` | Cria o usuário no Perun e o membro da VO `registry`, com a identidade IdP de origem + CUID. |
| `attribute-store` | Lê do Perun e-mail, nome e grupos. |
| `aarc-group-role-processor` | Converte grupos em entitlements AARC (`urn:geant:core-aai.local:group:…`). |
| `access-per-vo` | Libera o serviço se o entitlement exigido existe; senão, redireciona ao registrar. |
| `healthcheck` | `GET /healthcheck`. |

Integração com o perun-hpc:

- `SATOSA/configs/attributemaps/saml_uri.py` estende o mapa padrão do pysaml2 com
  `urn:cesnet:proxyidp:attribute:sourceIdPEntityID`. Só os mapas desse diretório são carregados.
- O SATOSA fala com a API do Perun pela rede `hpc-edge` (`PERUN_API_URL`, terminando em `/json/`).
- Enquanto o Perun usar certificado autoassinado, copie o `certs/hostcert.pem` do perun-hpc para
  `SATOSA/configs/certs/perun-hpc.pem`. O `start.sh` acrescenta os `.pem` desse diretório ao bundle de CAs.
- O metadado do SP do Perun vai em `deploy/satosa/metadata/perun-sp-metadata.xml`, baixado de
  `https://signup.<domínio>/Shibboleth.sso/Metadata` pela 443 pública.

Pendente (herdado da referência):

- `source-idp-entityid.yaml` e o `ext_source_name` do `attribute-store.yaml` estão fixos no IdP
  `idp4.cafeexpresso.rnp.br`; outros IdPs não são encontrados no Perun.
- `access-per-vo.yaml`: VO `teste` fixa no `error_url` e só o Portal HPC (`meu-cliente`, retorno em
  `https://localhost/`) tem requisito. Serviços fora de `service_access_requirements` e da skiplist são
  bloqueados.
- `error_url` do `accounts` e do `attribute-store` apontam para uma página que não existe.
