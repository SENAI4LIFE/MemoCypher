"""The texts of the window in Brazilian Portuguese, by their English wording.

The names in braces stay as they are. The full stop on its own is the decimal
separator of a file size.
"""

from __future__ import annotations

TEXTS = {
    "File": "Arquivo",
    "Open workspace...": "Abrir pasta...",
    "Add files...": "Adicionar arquivos...",
    "Add folder...": "Adicionar pasta...",
    "Refresh": "Atualizar",
    "Quit": "Sair",
    "Keys": "Chaves",
    "Generate key file...": "Gerar arquivo de chave...",
    "Copy key id of selection": "Copiar o id da chave da seleção",
    "Identify key for selection": "Identificar a chave da seleção",
    "View": "Exibir",
    "Toggle light / dark": "Alternar claro / escuro",
    "Language": "Idioma",
    "Help": "Ajuda",
    "Project page": "Página do projeto",
    "About": "Sobre",
    "Search files...": "Buscar arquivos...",
    "Clear": "Limpar",
    "Workspace": "Pasta",
    "Open": "Abrir",
    "All": "Todos",
    "Plaintext": "Não criptografados",
    "Encrypted": "Criptografados",
    "{shown} shown / {total} in workspace": "{shown} exibidos / {total} na pasta",
    "Name": "Nome",
    "Type": "Tipo",
    "Size": "Tamanho",
    "Status": "Situação",
    "Modified": "Modificado em",
    ".": ",",
    "folder": "pasta",
    "plaintext": "não criptografado",
    "encrypted": "criptografado",
    "key": "chave",
    "staged": "adicionado",
    "staged folder": "pasta adicionada",
    "{count} item(s)": "itens: {count}",
    "unreadable": "ilegível",
    "legacy": "formato antigo",
    "passphrase": "senha",
    "key ready": "chave disponível",
    "key missing": "falta a chave",
    "invalid": "inválida",
    "legacy key": "chave antiga",
    "Credential": "Senha ou chave",
    "Passphrase": "Senha",
    "Key file": "Arquivo de chave",
    "Not set": "Não definida",
    "Passphrase set": "Senha definida",
    "Set...": "Definir...",
    "Set passphrase": "Definir senha",
    "No key file selected": "Nenhum arquivo de chave selecionado",
    "Invalid: {reason}": "Inválido: {reason}",
    "Legacy Fernet key (decrypt only)": "Chave Fernet antiga (só para descriptografar)",
    "Generate new key file...": "Gerar novo arquivo de chave...",
    "Encrypt": "Criptografar",
    "Each file becomes an .age file; a folder becomes one .zip.age file. "
    "Older key files write .mcz.": "Cada arquivo vira um .age; uma pasta vira um único "
    ".zip.age. Arquivos de chave antigos gravam .mcz.",
    "Encrypt selection": "Criptografar seleção",
    "Decrypt": "Descriptografar",
    "Selected .age and .mcz (or legacy .enc) files are restored.": "Restaura os arquivos .age "
    "e .mcz selecionados (ou .enc antigos).",
    "Decrypt selection": "Descriptografar seleção",
    "Options": "Opções",
    "If the output exists": "Se a saída já existir",
    "Ask": "Perguntar",
    "Keep both": "Manter os dois",
    "Replace": "Substituir",
    "Skip": "Ignorar",
    "Report an error": "Indicar erro",
    "Delete each source after success": "Excluir cada original ao concluir",
    "Results": "Resultados",
    "Hide": "Ocultar",
    "Result": "Resultado",
    "Detail": "Detalhe",
    "ok": "concluído",
    "failed": "falhou",
    "skipped": "ignorado",
    "cancelled": "cancelado",
    "Ready": "Pronto",
    "Cancel": "Cancelar",
    "Cancelling...": "Cancelando...",
    "Encrypting {count} file(s)...": "Criptografando {count} arquivo(s)...",
    "Decrypting {count} file(s)...": "Descriptografando {count} arquivo(s)...",
    "Working on {name}": "Processando {name}",
    "{done} done, {failed} failed, {skipped} skipped": "Concluídos: {done}. "
    "Com falha: {failed}. Ignorados: {skipped}.",
    "Nothing to do.": "Nada a fazer.",
    "Nothing to do - {count} skipped.": "Nada a fazer. Ignorados: {count}.",
    "An operation is already running.": "Já há uma operação em andamento.",
    "An operation is running. Stop it and quit?": "Há uma operação em andamento. "
    "Interromper e sair?",
    "Added {count} item(s) to the working set.": "Itens adicionados à lista: {count}.",
    "Added {count} item(s). Folders encrypt as one archive.": "Itens adicionados à lista: "
    "{count}. Cada pasta vira um único arquivo.",
    "That path is not a folder.": "Esse caminho não é uma pasta.",
    "Listing truncated - very large folder.": "Lista incompleta: a pasta é muito grande.",
    "Choose a key file first.": "Escolha primeiro um arquivo de chave.",
    "Select one or more plaintext files or folders.": "Selecione um ou mais arquivos "
    "não criptografados ou pastas.",
    "Select one or more encrypted files.": "Selecione um ou mais arquivos criptografados.",
    "Select an encrypted file.": "Selecione um arquivo criptografado.",
    "Select an encrypted file or key with an id.": "Selecione um arquivo criptografado "
    "ou uma chave que tenha id.",
    "Encrypt folders": "Criptografar pastas",
    "{count} folder(s) will each be packed into a single encrypted zip file. "
    "The original folders are kept.\n\nContinue?": "Cada pasta selecionada (total: {count}) "
    "vira um único arquivo zip criptografado. As pastas originais são mantidas.\n\nContinuar?",
    "Select the legacy .key file": "Selecione o arquivo .key antigo",
    "MemoCypher key": "Chave do MemoCypher",
    "Legacy key": "Chave antiga",
    "All files": "Todos os arquivos",
    "Could not read key: {error}": "Não foi possível ler a chave: {error}",
    "Key file created - id {key_id}": "Arquivo de chave criado. Id: {key_id}",
    "Copied key id {key_id}": "Id da chave copiado: {key_id}",
    "Copy key id": "Copiar o id da chave",
    "Identify key": "Identificar a chave",
    "legacy container, decrypt with its .key": "arquivo antigo; use o .key correspondente",
    "needs its passphrase": "precisa da senha",
    "no key file found for id {key_id}": "nenhum arquivo de chave encontrado com o id {key_id}",
    "no key file found that opens it": "nenhum arquivo de chave encontrado abre este arquivo",
    "Reveal in file manager": "Mostrar no gerenciador de arquivos",
    "Remove from working set": "Remover da lista",
    "Enter a passphrase": "Digite uma senha",
    "Enter the passphrase": "Digite a senha",
    "Used with scrypt to derive the key. There is no recovery if you forget it.": "Usada com "
    "scrypt para derivar a chave. Não há recuperação em caso de esquecimento.",
    "The passphrase used to encrypt these files.": "A senha usada para criptografar "
    "estes arquivos.",
    "Confirm passphrase": "Confirmar senha",
    "Show passphrase": "Mostrar senha",
    "Short - 12+ characters or several words is stronger.": "Curta. É mais forte com "
    "12 ou mais caracteres, ou com várias palavras.",
    "Acceptable. A passphrase of several words is stronger.": "Aceitável. Uma senha com "
    "várias palavras é mais forte.",
    "Good length.": "Bom tamanho.",
    "The passphrase cannot be empty.": "A senha não pode ficar vazia.",
    "The passphrases do not match.": "As senhas não são iguais.",
    "OK": "OK",
    "Generate key file": "Gerar arquivo de chave",
    "Generate a new key file": "Gerar um novo arquivo de chave",
    "Creates a 256-bit key in a .mckey file. Anything encrypted with it can only be opened "
    "with this exact file.": "Cria uma chave de 256 bits em um arquivo .mckey. O que for "
    "criptografado com ela só abre com esse mesmo arquivo.",
    "Label (optional)": "Rótulo (opcional)",
    "File name": "Nome do arquivo",
    "Location": "Local",
    "Browse": "Procurar",
    "Back this file up to a separate, secure location immediately. If it is lost, the data "
    "it protects is unrecoverable.": "Guarde agora uma cópia deste arquivo em outro local "
    "seguro. Se ele for perdido, os dados que protege não poderão ser recuperados.",
    "Generate": "Gerar",
    "Enter a file name.": "Informe um nome de arquivo.",
    "That location is not a folder.": "Esse local não é uma pasta.",
    "A key file with that name already exists. Overwrite it?\n\n"
    "Files encrypted with the old key will no longer open.": "Já existe um arquivo de chave "
    "com esse nome. Sobrescrever?\n\n"
    "Os arquivos criptografados com a chave antiga não abrirão mais.",
    "Output already exists": "A saída já existe",
    "{count} output file(s) already exist": "Arquivos de saída que já existem: {count}",
    "Write the new files under a numbered name": "Grava os novos arquivos com um número no nome",
    "Overwrite the existing files": "Sobrescreve os arquivos existentes",
    "Leave the existing files, do nothing for those": "Mantém os arquivos existentes e "
    "não grava os novos",
    "About MemoCypher": "Sobre o MemoCypher",
    "Encrypts files and folders in the age format, with a passphrase\n"
    "or a key file. Opens the .mcz containers of earlier versions too.": "Criptografa arquivos "
    "e pastas no formato age, com uma senha\n"
    "ou um arquivo de chave. Também abre os arquivos .mcz das versões anteriores.",
    "Output already exists: {path}": "A saída já existe: {path}",
    "output already exists: {name}": "a saída já existe: {name}",
    "skipped, output exists: {name}": "ignorado, a saída já existe: {name}",
    "another file already targets {name}": "outro arquivo já será gravado em {name}",
    "another file of this run was written to {name}": "outro arquivo desta operação "
    "foi gravado em {name}",
    "left out {name}: {reason}": "ficou de fora {name}: {reason}",
    "link to a folder": "link para uma pasta",
    "link not followed: {error}": "link não seguido: {error}",
    "not a regular file": "não é um arquivo comum",
    "source not deleted: {reason}": "original não excluído: {reason}",
    "only files are removed, not folders": "só arquivos são excluídos, não pastas",
    "it was reached through a link": "foi acessado por um link",
    "no passphrase or key file supplied": "nenhuma senha ou arquivo de chave informado",
    "needs its key file, not a passphrase": "precisa do arquivo de chave, não de uma senha",
    "needs its passphrase, not a key file": "precisa da senha, não de um arquivo de chave",
    "unreadable container: {reason}": "arquivo criptografado ilegível: {reason}",
    "not a container that MemoCypher can read": "não é um arquivo criptografado "
    "que o MemoCypher reconheça",
    "legacy whole-file .enc container; pass a legacy .key": "arquivo .enc antigo; "
    "informe o .key correspondente",
    "filesystem error: {error}": "erro do sistema de arquivos: {error}",
    "unexpected error: {error}": "erro inesperado: {error}",
    "Operation cancelled.": "Operação cancelada.",
    "File does not exist: {path}": "O arquivo não existe: {path}",
    "Not a regular file: {path}": "Não é um arquivo comum: {path}",
    "File is not readable: {path}": "Sem permissão para ler o arquivo: {path}",
    "Not a directory: {path}": "Não é uma pasta: {path}",
    "Directory is not readable: {path}": "Sem permissão para ler a pasta: {path}",
    "Directory is not readable: {error}": "Não foi possível ler a pasta: {error}",
    "Could not find a free name near {path}": "Não foi possível encontrar um nome livre "
    "para {path}",
    "Input exceeds the maximum supported size.": "O arquivo ultrapassa o tamanho máximo aceito.",
    "Ciphertext is truncated or empty.": "Os dados criptografados estão incompletos ou vazios.",
    "Authentication failed: the file was truncated, reordered or modified.": "Falha na "
    "autenticação: o arquivo foi cortado, reordenado ou modificado.",
    "Authentication failed: the header was modified.": "Falha na autenticação: "
    "o cabeçalho foi modificado.",
    "Authentication failed: the last segment is empty.": "Falha na autenticação: "
    "o último segmento está vazio.",
    "Incorrect passphrase.": "Senha incorreta.",
    "This key file does not open the file.": "Este arquivo de chave não abre o arquivo.",
    "This key file does not match the container (container key id {key_id}).": "O arquivo foi "
    "criptografado com outra chave (id {key_id}).",
    "This key file opens .mcz containers only.": "Este arquivo de chave só abre arquivos .mcz.",
    "Cannot read key file: {error}": "Não foi possível ler o arquivo de chave: {error}",
    "The file holds no key.": "O arquivo não contém nenhuma chave.",
    "The file holds several keys; only one is expected.": "O arquivo contém várias chaves; "
    "só é esperada uma.",
    "The key is not complete, or has a wrong character.": "A chave está incompleta "
    "ou tem um caractere errado.",
    "An age key is written in capital letters.": "Uma chave age é escrita em letras maiúsculas.",
    "Unknown type of age key: {name}": "Tipo de chave age desconhecido: {name}",
    "No 'key:' line found.": "Falta a linha 'key:'.",
    "The 'key:' value is not valid base64.": "O valor de 'key:' não é um base64 válido.",
    "Key must decode to {wanted} bytes, got {got}.": "A chave deve ter {wanted} bytes, "
    "mas tem {got}.",
    "Key file is inconsistent: states id {stated} but the key fingerprints to {actual}.": "O "
    "arquivo de chave é inconsistente: informa o id {stated}, mas o id da chave é {actual}.",
    "Not a valid legacy Fernet key.": "Não é uma chave Fernet antiga válida.",
    "Legacy decryption failed: wrong key or the file is corrupted.": "Falha ao descriptografar "
    "o arquivo antigo: chave errada ou arquivo corrompido.",
    "Not a container that MemoCypher can read.": "Não é um arquivo criptografado "
    "que o MemoCypher reconheça.",
    "Not an age file.": "Não é um arquivo age.",
    "This version of the age format is not supported.": "Não há suporte a esta versão "
    "do formato age.",
    "age files stored as text (armor) are not supported.": "Não há suporte a arquivos age "
    "em formato de texto (armor).",
    "The header of the age file is malformed.": "O cabeçalho do arquivo age está malformado.",
    "The header of the age file is truncated or too long.": "O cabeçalho do arquivo age "
    "está incompleto ou é longo demais.",
    "The age file ends right after its header.": "O arquivo age termina logo após o cabeçalho.",
    "A passphrase cannot be combined with another key.": "Uma senha não pode ser combinada "
    "com outra chave.",
    "The scrypt work factor in the header is malformed.": "O fator de trabalho do scrypt "
    "no cabeçalho está malformado.",
    "The file asks for a scrypt work factor of {wanted}; the highest one accepted is {limit}.": "O "
    "arquivo pede um fator de trabalho {wanted} do scrypt; o maior aceito é {limit}.",
    "The X25519 share in the header is not valid.": "A parte X25519 no cabeçalho não é válida.",
    "The hybrid share in the header is not valid.": "A parte híbrida no cabeçalho não é válida.",
    "File is too short to be a MemoCypher container.": "O arquivo é curto demais "
    "para ser um .mcz do MemoCypher.",
    "Not a MemoCypher container (bad magic).": "Não é um arquivo .mcz do MemoCypher.",
    "Unsupported container version {version}.": "Não há suporte à versão {version} do formato.",
    "Container header is truncated.": "O cabeçalho está incompleto.",
    "Container header length is out of range.": "O tamanho do cabeçalho está fora do limite.",
    "Container header is not valid JSON.": "O cabeçalho não é um JSON válido.",
    "Container header is incomplete or malformed.": "O cabeçalho está incompleto ou malformado.",
    "Container key id is malformed.": "O id da chave no cabeçalho está malformado.",
    "Container stream parameters are malformed.": "Os parâmetros dos segmentos "
    "no cabeçalho estão malformados.",
    "Container segment size is out of range.": "O tamanho dos segmentos está fora do limite.",
    "Unknown credential type {name!r}.": "Tipo de credencial desconhecido: {name!r}.",
    "Unknown KDF: {name!r}": "Função de derivação de chave desconhecida: {name!r}",
    "Malformed KDF parameters": "Os parâmetros da função de derivação de chave "
    "estão malformados",
    "KDF parameters are missing or out of range.": "Os parâmetros da função de derivação "
    "de chave faltam ou estão fora do limite.",
    "Container has no KDF block but a passphrase was given.": "O arquivo não traz os dados "
    "necessários para usar uma senha.",
    "Encryption header unexpectedly large.": "O cabeçalho de criptografia é grande demais.",
}
