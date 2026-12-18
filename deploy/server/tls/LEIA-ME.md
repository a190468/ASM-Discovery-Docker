# Certificado HTTPS próprio (opcional)

Deixe esta pasta vazia para o servidor usar o certificado autoassinado que ele gera
sozinho. Para usar um certificado seu (de um domínio do cliente ou da CA interna da
empresa), coloque aqui dois arquivos, com estes nomes:

- `cert.pem`: o certificado, em PEM. Se houver certificados intermediários, coloque-os
  no mesmo arquivo, logo depois do certificado do servidor (o "fullchain").
- `key.pem`: a chave privada, em PEM, sem senha.

O servidor roda como o usuário 10001 dentro do container e precisa ler os dois:

```bash
sudo chown 10001 cert.pem key.pem
sudo chmod 600 key.pem
```

O servidor confere esta pasta a cada hora e troca de certificado sozinho. Para valer na
hora, rode `docker compose restart asm-server`. Os arquivos ficam fora do git (veja o
`.gitignore` desta pasta). Detalhes no README, seção "HTTPS e o certificado".
