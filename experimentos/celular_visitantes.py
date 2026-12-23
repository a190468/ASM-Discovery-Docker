"""Experimento descartável: a página do celular sobrevive à troca de Wi-Fi?

Não faz parte do produto. Só usa a biblioteca padrão, não grava nada em disco
e encerra sozinho depois de 30 minutos (ou com Ctrl+C).
"""
import http.server
import json
import re
import secrets
import socket
import subprocess
import threading

PORTA = 8090
MINUTOS = 30
CODIGO = secrets.token_hex(8)
sessoes = {}
trava = threading.Lock()

PAGINA = """<!doctype html><html lang="pt-BR"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Teste de visitantes</title>
<style>body{font:18px/1.45 system-ui,sans-serif;margin:0;padding:24px;color:#1c1c1e;max-width:480px}
h1{font-size:25px;line-height:1.25}li{margin:12px 0}button{width:100%;padding:16px;font:600 18px system-ui;border:0;
border-radius:12px;background:#0a6be0;color:#fff}button:disabled{background:#8a8a90}
#r{margin-top:20px;padding:16px;border-radius:12px;background:#f0f0f3}#r:empty{display:none}#r b{display:block;font-size:21px}</style>
<h1>Agora troque o Wi-Fi do celular</h1>
<ol><li><b>Desligue os dados móveis</b> (4G/5G).</li><li>Conecte no <b>Wi-Fi de visitantes</b>.</li>
<li>Volte para esta página e toque em <b>Testar</b>.</li></ol>
<button id="b">Testar</button><div id="r" role="status"></div>
<script>
(function(){
var K='asm-exp-__CODIGO__',s;
try{s=JSON.parse(localStorage.getItem(K))}catch(e){}
if(!s)s={id:Math.random().toString(16).slice(2,14),cargas:0,saiu:0,res:null,enviado:false};
s.cargas++;
function guarda(){try{localStorage.setItem(K,JSON.stringify(s))}catch(e){}}
guarda();
var b=document.getElementById('b'),r=document.getElementById('r');
function mostra(t,d){r.textContent='';var x=document.createElement('b');x.textContent=t;r.appendChild(x);r.appendChild(document.createTextNode(d))}
function pede(u,o,ms){var c=new AbortController(),t=setTimeout(function(){c.abort()},ms);o.signal=c.signal;o.cache='no-store';
 return fetch(u,o).then(function(x){return x.type==='opaque'?'ok':x.text()}).then(function(v){clearTimeout(t);return v},function(){clearTimeout(t);return null})}
function servidor(){return pede('/codigo?id='+s.id,{},4000).then(function(v){
 if(!v)return null;try{v=JSON.parse(v)}catch(e){return null}return v.codigo==='__CODIGO__'?v:null})}
function tenta(n){return servidor().then(function(v){return v||n<=1?v:tenta(n-1)})}
var T={vaza:['VAZA','O celular chegou ao servidor pelo Wi-Fi de visitantes.'],
 isolada:['ISOLADA','O celular tem internet, mas não chegou ao servidor.'],
 sem_internet:['NÃO DEU PARA CONCLUIR','O celular está sem internet. Confira o Wi-Fi e toque em Testar de novo.'],
 nao_trocou:['O WI-FI PARECE SER O MESMO','O endereço do celular não mudou. Confira se está no Wi-Fi de visitantes e toque em Testar de novo.']};
function resultado(){var t=T[s.res],f=s.enviado?' Resultado enviado ao servidor. Pode fechar a página.':
 (s.res==='isolada'?' Agora volte para o Wi-Fi principal e abra esta página: o resultado vai sozinho.':'');
 mostra(t[0],t[1]+f)}
function envia(){if(!s.res||s.enviado||s.res==='nao_trocou'||s.res==='sem_internet')return;
 pede('/resultado',{method:'POST',body:JSON.stringify({id:s.id,res:s.res,cargas:s.cargas,saiu:s.saiu})},4000).then(function(v){
 if(v==='recebido'){s.enviado=true;guarda();resultado()}})}
b.onclick=function(){b.disabled=true;mostra('Testando…','Leva até 15 segundos.');
 Promise.all([tenta(3),pede('https://www.gstatic.com/generate_204',{mode:'no-cors'},6000)]).then(function(v){
 s.res=v[0]?(v[0].mudou?'vaza':'nao_trocou'):(v[1]?'isolada':'sem_internet');s.enviado=false;guarda();b.disabled=false;resultado();envia()})};
document.addEventListener('visibilitychange',function(){if(document.hidden){s.saiu++;guarda()}else envia()});
if(s.res)resultado();else if(s.cargas>1)mostra('A PÁGINA FOI RECARREGADA','Isso já é um resultado útil. Pode anotar e tentar de novo.');
pede('/chegou',{method:'POST',body:JSON.stringify({id:s.id,cargas:s.cargas,res:s.res})},4000);
setInterval(envia,5000);
})();
</script></html>""".replace("__CODIGO__", CODIGO)


def mac(ip):
    """Endereço físico do celular, usado só para comparar; nunca é impresso."""
    try:
        saida = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    achado = re.search(r"lladdr (\S+)", saida)
    return achado.group(1) if achado else ""


def aparelho(ua):
    nome = "iPhone/iPad" if re.search("iPhone|iPad", ua) else "Android" if "Android" in ua else "Outro aparelho"
    nav = ("Chrome" if re.search("CriOS|Chrome", ua) and not re.search("EdgA|SamsungBrowser", ua)
           else "Samsung Internet" if "SamsungBrowser" in ua
           else "Firefox" if re.search("Firefox|FxiOS", ua) else "Safari" if "Safari" in ua else "outro navegador")
    return f"{nome}, {nav}"


class Pagina(http.server.BaseHTTPRequestHandler):
    timeout = 15

    def responde(self, corpo, tipo="text/plain", status=200):
        dados = corpo.encode()
        self.send_response(status)
        self.send_header("Content-Type", tipo + "; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(dados)

    def do_GET(self):
        if self.path == "/":
            return self.responde(PAGINA, "text/html")
        achado = re.fullmatch(r"/codigo\?id=([0-9a-f]{1,14})", self.path)
        if not achado:
            return self.responde("não existe", status=404)
        ip = self.client_address[0]
        agora = (ip, mac(ip))
        with trava:
            s = sessoes.get(achado.group(1))
            mudou = bool(s) and agora != s["origem"]
            if s:
                s["mudou"] = mudou
        return self.responde(json.dumps({"codigo": CODIGO, "mudou": mudou}), "application/json")

    def do_POST(self):
        try:
            tamanho = int(self.headers.get("Content-Length", "0"))
            if not 0 < tamanho <= 500:
                raise ValueError
            d = json.loads(self.rfile.read(tamanho))
            ident, cargas = d["id"], int(d["cargas"])
            if not re.fullmatch(r"[0-9a-f]{1,14}", ident):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self.responde("inválido", status=400)
        ip = self.client_address[0]
        quem = aparelho(self.headers.get("User-Agent", ""))
        if self.path == "/chegou":
            origem = (ip, mac(ip))
            with trava:
                novo = ident not in sessoes and len(sessoes) < 50
                if novo:
                    sessoes[ident] = {"origem": origem, "mudou": None}
            if novo:
                print(f"[{quem}] página aberta. Agora troque o Wi-Fi do celular.", flush=True)
            elif cargas > 1 and not d.get("res"):
                print(f"[{quem}] A PÁGINA FOI RECARREGADA antes do teste ({cargas - 1}x).", flush=True)
            return self.responde("ok")
        if self.path == "/resultado" and d.get("res") in ("vaza", "isolada"):
            print(f"\n===== RESULTADO: {quem} =====")
            print("Rede de visitantes:", "VAZA" if d["res"] == "vaza" else "ISOLADA")
            print("Página recarregada:", "não" if cargas == 1 else f"sim ({cargas - 1}x)")
            print("Saiu e voltou para a página:", "sim" if d.get("saiu") else "não")
            print("=" * 40, flush=True)
            return self.responde("recebido")
        return self.responde("não existe", status=404)

    def log_message(self, *_):
        pass


def meu_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # não envia nada: só descobre o IP de saída
        return s.getsockname()[0]
    except OSError:
        return "IP-DO-SERVIDOR"
    finally:
        s.close()


if __name__ == "__main__":
    servidor = http.server.ThreadingHTTPServer(("0.0.0.0", PORTA), Pagina)
    servidor.daemon_threads = True
    fim = threading.Timer(MINUTOS * 60, servidor.shutdown)
    fim.daemon = True
    fim.start()
    print(f"\nNo celular, ainda no Wi-Fi principal, abra:  http://{meu_ip()}:{PORTA}\n")
    print(f"Encerra sozinho em {MINUTOS} minutos. Para parar antes: Ctrl+C.\n", flush=True)
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        pass
    print("Encerrado. Nada ficou instalado.")
