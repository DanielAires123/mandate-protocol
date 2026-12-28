# Mandate Protocol v0.1 — Resumo de segurança (PT-PT)

**Data:** 28-12-2026 · **Estado:** rascunho para o MVP · Documentos completos: `PROTOCOL_v0.1.md`, `CRYPTO_SPEC.md`, `THREAT_MODEL.md`.

## O que é

O Mandate Protocol permite que uma pessoa autorize um agente de IA a agir em seu nome **dentro de limites claros, durante pouco tempo e com revogação rápida**. Qualquer API ou servidor MCP consegue verificar essa autorização.

Um **Mandato Assinado** diz: «a pessoa H autoriza o agente com a chave A a fazer ações dos tipos X, até ao valor Y, junto destes destinatários, até à hora Z, salvo revogação». Cada pedido do agente leva ainda uma assinatura própria, que prova que quem apresenta o mandato tem a chave privada do agente.

## Como funciona

1. O agente pede um mandato. O **ecrã de consentimento** (cofre Mandate) mostra, a partir dos dados estruturados, o agente, o serviço de destino, as permissões, os limites e a validade.
2. A pessoa aprova com **Passkey** (Face ID, impressão digital ou PIN do dispositivo). Não é necessário qualquer hardware biométrico externo.
3. O mandato fica ligado à chave do agente e a **um único serviço de destino**.
4. Em cada pedido, o agente assina o método, o endereço, o conteúdo e o próprio mandato (HTTP Message Signatures, RFC 9421).
5. O serviço verifica a aprovação humana, a assinatura do agente, os limites, a validade, a repetição de pedidos e a revogação. Depois emite um **recibo assinado**.
6. A pessoa pode revogar um mandato, todos os mandatos de um agente, ou tudo, num só sítio.

## Decisões técnicas principais

- **Aprovação humana:** WebAuthn/Passkey com ES256 (P-256) e verificação do utilizador obrigatória. O desafio WebAuthn é o hash SHA-256 do mandato, pelo que qualquer alteração ao mandato invalida a aprovação.
- **Ligação da credencial:** a chave pública da Passkey só é aceite se vier acompanhada de uma «ligação de credencial» assinada pelo emissor. Sem isto, qualquer pessoa poderia incluir a sua própria chave.
- **Agente:** chaves Ed25519, uma assinatura por pedido.
- **Valores monetários:** guardados como texto decimal (por exemplo `"50.00"`), nunca como números de vírgula flutuante. Há um limite por ação (`maxAmount`) e um limite acumulado (`maxTotalAmount`).
- **Dois modos:** *direto* (recomendado: o serviço verifica a própria assinatura da Passkey) e *contra-assinado pelo emissor* (mais simples, mas obriga a confiar totalmente no emissor).
- **Revogação:** endpoint de estado assinado + notificações webhook + mandatos de curta duração (recomendado até 15 minutos para ações sensíveis; máximo de 24 horas). Se o estado de revogação não puder ser confirmado, as ações sensíveis são recusadas.
- **Interoperabilidade:** cabeçalhos `X-Mandate-Token`, `Signature-Input`/`Signature` e `X-Agent-Signature`; em MCP, `_meta["protocol.mandate/authorization"]` (o MCP exige chaves `_meta` com prefixo); ponte conceptual com o Google AP2, doado à FIDO Alliance em abril de 2026.

## Garantias de segurança

1. **O mandato não pode ser alterado.** Mudar permissões, montantes, destinatários, agente, serviço ou validade invalida a aprovação humana.
2. **Um mandato roubado não chega.** Sem a chave privada do agente, o mandato não pode ser usado. Pedidos capturados não podem ser repetidos nem reencaminhados para outro destino.
3. **Autoridade limitada e revogável.** Validade curta, limites de utilização, ligação a um único serviço, revogação com recusa por defeito e recibos assinados e encadeados, úteis como prova técnica em disputas, auditorias SOC 2 e responsabilização RGPD.

## Riscos residuais (ditos com franqueza)

1. **Não é prova de humanidade única.** Uma Passkey prova que alguém capaz de desbloquear um autenticador registado aprovou o mandato. Não prova que se trata de uma pessoa única. Uma pessoa pode ter várias Passkeys. A comunicação pública não deve afirmar o contrário.
2. **A pessoa pode aprovar um mandato demasiado amplo ou prejudicial**, por exemplo devido a engenharia social ou a excesso de pedidos de aprovação. A injeção de prompts também pode causar ações indesejadas **dentro** do que foi autorizado.
3. **Confiança no emissor e na implementação.** O emissor associa credenciais a pessoas e informa o estado de revogação; um emissor malicioso pode mentir sobre o estado. A segurança depende ainda de registos de nonces e contadores atómicos e partilhados, e de não existirem caminhos antigos (por exemplo, chaves de API) que contornem o mandato.

## Alerta sobre o código atual

A análise de `packages/sdk-ts` encontrou diferenças face a esta especificação. A mais grave: o SDK confia na chave pública humana incluída no próprio mandato, sem ligação assinada pelo emissor, o que permite a qualquer pessoa forjar um mandato. Também aceita uma assinatura humana sem WebAuthn, não confirma o hash do corpo do pedido, usa valores monetários numéricos, permite *wildcards* e usa nomes de cabeçalhos e de campo MCP diferentes. Estas diferenças devem ser corrigidas antes de qualquer lançamento público. A lista completa está na secção 8 de `THREAT_MODEL.md`.

## Verificação efetuada

- `mandate.schema.json` e `revocation.schema.json`: válidos segundo JSON Schema Draft 2020-12; 23 testes de instâncias válidas e inválidas passaram.
- Vetores de teste criptográficos em `test-vectors/`: 17 verificações passaram, incluindo dois casos negativos de adulteração.
