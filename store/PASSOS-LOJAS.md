# Passos oficiais: Android (Play Store) e Windows (Microsoft Store)

## 0. Antes de começar (já feito)
- Domínio com HTTPS: https://radar.cyberatlas.pt
- manifest.json completo, ícones PNG (incluindo maskable), service worker, política de privacidade
- Ficheiro .nojekyll na raiz (necessário para o GitHub Pages servir a pasta .well-known)

## 1. Testar a PWA (grátis)
1. Abre https://www.pwabuilder.com e cola https://radar.cyberatlas.pt
2. Confirma que o relatório mostra manifesto, service worker e ícones válidos.
3. Se aparecer algum aviso, envia-me a captura.

## 2. Android (Google Play)
1. Cria a conta em https://play.google.com/console (pagamento único da Google; confirma o valor atual).
2. No PWABuilder escolhe "Package for stores → Android".
   - Package ID sugerido: pt.cyberatlas.radar
   - Deixa o PWABuilder gerar a chave de assinatura e GUARDA o ficheiro .keystore e as palavras-passe num sítio seguro (sem a chave não consegues atualizar a app).
3. Descarrega o pacote (.aab) e o ficheiro assetlinks.json que ele gera.
4. Carrega o assetlinks.json no repositório em .well-known/assetlinks.json
   (assim a app abre em ecrã inteiro, sem barra do navegador).
5. No Play Console cria a app, carrega o .aab e preenche a ficha com os textos de FICHA-LOJAS.md.
6. Contas pessoais novas: a Google costuma exigir um teste fechado com cerca de 12 testadores durante 14 dias antes de publicar em produção. Confirma as regras atuais no Play Console.

## 3. Windows (Microsoft Store)
1. Regista-te em https://partner.microsoft.com/dashboard (conta de programador).
2. No PWABuilder escolhe "Package for stores → Windows" e descarrega o pacote.
3. Cria a app no Partner Center, carrega o pacote e usa os textos e as imagens de store/.

## 4. iPhone e Mac
Sem loja por agora: os utilizadores abrem https://radar.cyberatlas.pt no Safari e escolhem Partilhar → Adicionar ao ecrã principal (iPhone) ou Ficheiro → Adicionar ao Dock (Mac).
