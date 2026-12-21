# Guias do ASM-Discovery Docker

Documentação para quem instala, opera e usa o produto. Os detalhes de projeto e as
decisões ficam em [`../ARCHITECTURE.md`](../ARCHITECTURE.md).

| Guia | Para quem | O que traz |
| :--- | :--- | :--- |
| [Instalação](instalacao.md) | Quem sobe o servidor e os agentes | Requisitos, modo de uma rede só, servidor central, **agente adicional** passo a passo, conferência final |
| [Infraestrutura](infraestrutura.md) | Quem desenha ou aprova a rede do cliente | Desenho da arquitetura, portas, fluxos, dados guardados, o que sai para a internet, fronteiras de segurança |
| [Técnico (operação)](tecnico.md) | Quem mantém o servidor no dia a dia | Atualizar, backup e restauração, usuários e senhas, certificado, agentes offline, problemas comuns |
| [Uso do software](uso.md) | Técnicos que atendem a rede | Cada tela explicada em linguagem simples, com o que fazer em cada caso |

O vídeo de uso (cerca de 2 minutos, dados de demonstração do `make dev-demo`) acompanha estes guias fora do
repositório, porque é grande para o git. As imagens das telas ficam em [`img/`](img).
