---
title: "Device Code Phishing: rilevamento, investigazione e contenimento"
date: 2026-12-06 09:00:00 +0100
categories: [Cybersecurity, Identity Security]
tags: [entra-id, threat-hunting, incident-response, oauth, mitre-attack]
toc: true
mermaid: true
pin: true
published: true
description: "Un approccio operativo alla gestione del Device Code Phishing in Microsoft Entra ID e Microsoft 365."
---

**Indice**

- [Introduzione](#introduzione)
- [1. Anatomia dell'attacco](#anatomia)
- [2. Contenimento immediato](#contenimento)
- [3. Detection & Threat Hunting](#hunting)
- [4. Valutazione dell'impatto](#impatto)
- [5. Prevenzione](#prevenzione)
- [Conclusioni e nota personale](#conclusioni)
- [Riferimenti](#riferimenti)

## Introduzione
{: #introduzione }

Il Device Code Phishing sfrutta un meccanismo legittimo di autenticazione per ottenere accesso non autorizzato alle risorse aziendali, anche in presenza di autenticazione multifattore (MFA).

In questo articolo presento il mio approccio alla gestione di questa minaccia in ambienti Microsoft Entra ID e Microsoft 365, concentrandomi sul contenimento, sul Threat Hunting e sulla prevenzione.

L'obiettivo non è soltanto comprendere il funzionamento dell'attacco, ma capire come affrontarlo dal punto di vista di un analista di sicurezza.

## 1. Anatomia dell'attacco
{: #anatomia }

Il Device Code Flow è un meccanismo previsto da OAuth 2.0 che permette di autorizzare l'accesso a un'applicazione autenticandosi da un altro dispositivo. Un esempio comune è l'associazione di un account a una Smart TV attraverso un codice inserito sullo smartphone.

Nel Device Code Phishing, l'attaccante induce la vittima a inserire un codice e completare l'autenticazione sul portale legittimo Microsoft. L'utente può soddisfare anche i requisiti MFA senza rendersi conto che sta autorizzando una richiesta avviata dall'attaccante, il quale può ottenere token senza necessariamente conoscere la password della vittima.

### Distribuzione della campagna

La campagna può essere veicolata attraverso caselle di posta legittime precedentemente compromesse. Il superamento dei controlli SPF, DKIM e DMARC non garantisce quindi la legittimità del contenuto. Anche la presenza di collegamenti malevoli all'interno di PDF può complicare la detection automatica.

Non limiterei l'analisi alla reputazione del mittente, ma approfondirei gli header, gli allegati e la destinazione effettiva dei collegamenti.

```mermaid
sequenceDiagram
    participant A as Attaccante
    participant V as Vittima
    participant E as Entra ID
    Note over A,E: Richiesta di autorizzazione
    A-->>V: Messaggio di phishing
    V->>E: Codice e autenticazione
    E-->>V: Verifica ed eventuale MFA
    Note over E: Valutazione delle policy
    E-->>A: Token, se autorizzati
```

*Figura 1 — Rappresentazione semplificata del flusso.*

### I token coinvolti

Il client dell'attaccante può ottenere un Access Token e, se previsto dalla richiesta autorizzata, un Refresh Token. Il PRT non è un risultato diretto del normale Device Code Flow.

| Token | Funzione |
| --- | --- |
| AT — Access Token | Accesso a una specifica risorsa nei limiti delle autorizzazioni concesse. |
| RT — Refresh Token | Richiesta di nuovi token senza necessariamente ripetere l'autenticazione. |
| PRT — Primary Refresh Token | Supporto al Single Sign-On (SSO), attraverso i meccanismi di autenticazione Microsoft. |

Nella campagna [Storm-2372](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/), Microsoft ha documentato l'utilizzo del Client ID del Microsoft Authentication Broker da parte dell'attaccante, seguito dalla registrazione di un dispositivo non autorizzato e dall'acquisizione di un PRT. Questo non implica la compromissione del software broker installato sulla macchina della vittima.

La registrazione del dispositivo è una possibile evoluzione dell'attacco, non un requisito iniziale. In determinate condizioni, anche l'aggiunta di una passkey non autorizzata potrebbe consentire una nuova autenticazione dopo il reset della password e la revoca delle sessioni, se le policy lo permettono.

### MITRE ATT&CK

| Tecnica | Comportamento |
| --- | --- |
| [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Spearphishing Link |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Acquisizione di token applicativi |
| [T1550.001](https://attack.mitre.org/techniques/T1550/001/) | Utilizzo di token compromessi |
| [T1098.005](https://attack.mitre.org/techniques/T1098/005/) | Registrazione di dispositivi |
| [T1098](https://attack.mitre.org/techniques/T1098/) | Manipolazione dell'account |

La mappatura descrive possibili comportamenti, non una sequenza obbligatoria di attività.

### Considerazioni operative

L'architettura di autenticazione e autorizzazione di Entra ID è complessa. Le conseguenze di una compromissione dipendono dal tipo di token, dalle autorizzazioni concesse e dalle policy applicate.

Durante un incidente ritengo prioritario contenere la minaccia anche quando non si dispone ancora di un quadro completo dell'attacco. Contenimento e investigazione dovrebbero procedere parallelamente, preservando le evidenze e verificando l'efficacia delle misure adottate.

```mermaid
flowchart TD
    A["Sospetta compromissione"] --> B["Valutazione iniziale"]
    B --> C["Contenimento"]
    B --> D["Conservazione evidenze"]
    C --> E["Verifica efficacia"]
    D --> F["Ricostruzione attacco"]
    E --> G["Valutazione complessiva"]
    F --> G
    G --> H["Remediation e prevenzione"]
```

## 2. Contenimento immediato
{: #contenimento }

Procederei parallelamente su due fronti: interrompere l'accesso non autorizzato e limitare la diffusione della campagna.

### Contenimento dell'identità

In presenza di un fondato sospetto di compromissione:

- Disabilitazione temporanea dell'account e revoca delle sessioni.
- Reset della password presso la sorgente di identità appropriata.
- Verifica e disabilitazione dei dispositivi non autorizzati.
- Verifica e rimozione dei metodi di autenticazione non autorizzati.

La revoca delle sessioni non garantisce l'interruzione immediata di ogni accesso: alcuni Access Token potrebbero rimanere validi fino alla scadenza, a seconda del servizio e dei meccanismi di revoca supportati.

Prima di riabilitare l'account, verificherei l'efficacia delle misure e l'eventuale presenza di ulteriori forme di persistenza.

### Contenimento della campagna

Acquisirei e conserverei in modo sicuro una copia del messaggio originale, preferibilmente in formato EML, comprensiva di header e allegati, senza ritardare la rimozione dei messaggi malevoli.

- Analisi del messaggio ed estrazione degli indicatori di compromissione (IOC).
- Identificazione dei destinatari e degli eventuali inoltri interni.
- Rimozione tempestiva delle email malevole dalle caselle di posta.
- Blocco mirato degli indicatori verificati e comunicazione agli utenti coinvolti.
- Eventuale segnalazione al mittente esterno attraverso un canale affidabile, se sospettato di compromissione.

Non limiterei la ricerca al mittente originale: un dipendente potrebbe aver inoltrato il messaggio ad altri colleghi, contribuendo involontariamente alla diffusione. Estenderei quindi l'analisi a oggetto, URL e hash degli allegati.

```mermaid
flowchart TD
    A["Mittente esterno"] --> B["Utente A"]
    A --> C["Utente B"]
    A --> D["Utente C"]
    C -. Inoltro interno .-> E["Utente D"]
    C -. Inoltro interno .-> F["Utente E"]
```

*Figura 3 — Scenario illustrativo: una ricerca per il solo mittente originale potrebbe individuare tre destinatari anziché cinque.*

### Limiti dei blocchi basati sugli IOC

Considero il blocco di IP, domini e URL una misura complementare, non risolutiva: gli indicatori possono cambiare rapidamente. Inoltre, bloccare indiscriminatamente IP di infrastrutture condivise, come quelle di Cloudflare, potrebbe causare disservizi a risorse legittime.

Prima di applicare un blocco, valuterei l'attendibilità dell'indicatore, il contesto infrastrutturale e la disponibilità di contromisure più selettive.

## 3. Detection & Threat Hunting
{: #hunting }

La segnalazione iniziale potrebbe rappresentare soltanto una parte di una campagna più ampia. Estenderei quindi l'investigazione all'intero tenant, correlando posta elettronica e identità.

> Le query sono esempi investigativi basati sugli schemi documentati da Microsoft, non validati in laboratorio. La disponibilità degli eventi dipende da licenze, integrazioni, configurazione e retention. Gli identificativi e gli IP sono esemplificativi.
{: .prompt-info }

### 3.1 Diffusione della campagna

In Defender XDR utilizzerei `EmailEvents` per identificare destinatari e consegna, `EmailAttachmentInfo` per gli allegati ed `EmailUrlInfo` per i collegamenti.

**Query 01 — Ricerca di un allegato (Defender XDR)**

```kql
let hash = "<SHA256>";
EmailAttachmentInfo
| where Timestamp > ago(30d)
| where SHA256 == hash
| distinct NetworkMessageId, RecipientEmailAddress
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(30d)
) on NetworkMessageId, RecipientEmailAddress
| project Timestamp, SenderFromAddress,
          RecipientEmailAddress, Subject,
          EmailDirection, DeliveryAction
```

La ricerca permette di individuare messaggi correlati anche quando il mittente cambia. Se SHA256 non è popolato, utilizzerei SHA1 ove disponibile, oppure altri indicatori. Nessun singolo criterio garantisce una copertura completa degli inoltri.

### 3.2 Identificazione degli accessi Device Code

**Query 02 — Sign-in Device Code (Sentinel / Log Analytics)**

```kql
SigninLogs
| where TimeGenerated > ago(30d)
| where AuthenticationProtocol =~ "deviceCode"
| project TimeGenerated, UserPrincipalName,
          AppDisplayName, ResourceDisplayName,
          IPAddress, Location, ResultType,
          ConditionalAccessStatus
| order by TimeGenerated desc
```

Distinguerei gli accessi riusciti (`ResultType == "0"`) da quelli non riusciti e approfondirei anomalie relative agli IP, alle applicazioni e alle identità. Un accesso Device Code riuscito non è di per sé prova di compromissione.

Estenderei l'analisi ai log non interattivi, considerando anche `OriginalTransferMethod`, ove disponibile, per individuare accessi derivati dal Device Code Flow.

### 3.3 Dispositivi e metodi di autenticazione

**Query 03 — Possibili forme di persistenza (Sentinel / Log Analytics)**

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where ActivityDisplayName in~ (
    "Register device", "Add device"
)
    or ActivityDisplayName contains "security info"
    or ActivityDisplayName contains "Passkey"
    or ActivityDisplayName contains "authentication method"
| project TimeGenerated, ActivityDisplayName,
          Result, InitiatedBy, TargetResources
| order by TimeGenerated desc
```

La ricerca è preliminare e non esaustiva. Correlerei gli eventi con gli accessi sospetti e verificherei eventuali modifiche non autorizzate ai metodi MFA.

Il nome di un dispositivo non ne garantisce la legittimità: utilizzerei Device ID, data di registrazione, utente associato, join type, gestione, conformità e riscontro con l'inventario aziendale. Intune può fornire ulteriori informazioni: un dispositivo registrato non è necessariamente gestito o conforme.

### Limiti della detection automatica

La presenza di Defender XDR non garantisce il rilevamento di ogni compromissione. Ritengo fondamentale affiancare alle detection automatiche il Threat Hunting proattivo, senza interpretare l'assenza di alert come assenza di attività malevole.

## 4. Valutazione dell'impatto
{: #impatto }

La compromissione iniziale non coincide necessariamente con l'esfiltrazione dei dati. Un attaccante potrebbe cercare di mantenere l'accesso nel tempo attraverso sessioni valide o altre forme di persistenza.

Attraverso Defender XDR e Purview Audit, ove disponibili, approfondirei le richieste Microsoft Graph, gli accessi alla posta, la consultazione e il download di documenti SharePoint e OneDrive, nonché eventuali regole di inoltro della posta.

Non limiterei l'investigazione agli IP inizialmente identificati, poiché potrebbero cambiare nel corso dell'attacco. Utilizzerei anche gli identificativi degli account, dei dispositivi e, ove disponibili, delle sessioni.

```mermaid
flowchart TD
    A["Autenticazioni sospette"] --> B["IP / Account ID / Device ID"]
    B --> C["Correlazione temporale"]
    C --> D["Microsoft Graph"]
    C --> E["Exchange Online"]
    C --> F["SharePoint e OneDrive"]
    D --> G["Valutazione impatto"]
    E --> G
    F --> G
```

**Query 04 — Attività Microsoft Graph (Defender XDR)**

```kql
let suspiciousIP = "203.0.113.42";
let accountId = "<ACCOUNT_OBJECT_ID>";
GraphAPIAuditEvents
| where Timestamp > ago(30d)
| where IpAddress == suspiciousIP
    or AccountObjectId == accountId
| project Timestamp, AccountObjectId,
          IpAddress, RequestUri, ResponseStatusCode
| order by Timestamp asc
```

L'obiettivo è comprendere la natura delle richieste API e il loro esito.

**Query 05 — Accesso ai dati cloud (Defender XDR)**

```kql
let suspiciousIP = "203.0.113.42";
let accountId = "<ACCOUNT_OBJECT_ID>";
CloudAppEvents
| where Timestamp > ago(30d)
| where IPAddress == suspiciousIP
    or AccountObjectId == accountId
| where ActionType in~ (
    "MailItemsAccessed", "FileAccessed", "FileDownloaded"
)
| project Timestamp, AccountDisplayName,
          IPAddress, Application, ActionType, RawEventData
| order by Timestamp asc
```

Cercherei evidenze di accesso alla posta e ai documenti. Le corrispondenze per IP o account sono piste investigative, non attribuzioni certe; anche un download o una richiesta API riuscita non costituisce automaticamente una prova di esfiltrazione.

L'assenza di evidenze va interpretata considerando copertura e conservazione della telemetria. Ritengo fondamentale distinguere ciò che l'attaccante avrebbe potuto fare da ciò che le evidenze dimostrano abbia effettivamente fatto.

## 5. Prevenzione
{: #prevenzione }

Microsoft raccomanda di bloccare il Device Code Flow laddove non necessario, tramite Conditional Access. Tuttavia, infrastrutture ibride, applicazioni legacy, licenze differenti e diversi livelli di maturità tecnologica richiedono una valutazione dell'impatto operativo.

### Conditional Access

Identificherei gli utilizzi legittimi del protocollo, comprese eventuali dipendenze dalla registrazione dei dispositivi, definendo eccezioni strettamente necessarie. Valuterei l'impatto in modalità Report-only e procederei con un'attivazione progressiva, monitorando i risultati.

```mermaid
flowchart TD
    A["Analisi utilizzi Device Code"] --> B["Blocco ed eventuali eccezioni"]
    B --> C["Report-only"]
    C --> D{"Impatto accettabile?"}
    D -->|No| B
    D -->|Si| E["Attivazione progressiva"]
    E --> F["Monitoraggio"]
```

Valuterei inoltre la protezione della registrazione dei dispositivi e dei metodi di autenticazione, i requisiti di conformità e l'adozione di metodi MFA resistenti al phishing. Questi ultimi rappresentano un controllo complementare, non una garanzia contro il Device Code Phishing.

L'obiettivo è ridurre il rischio senza compromettere la continuità operativa.

### Security Awareness

Il fattore umano rappresenta uno degli elementi più vulnerabili della sicurezza di un'organizzazione. Nel Device Code Phishing la vittima può interagire con un portale Microsoft autentico: riconoscere siti contraffatti non è sufficiente.

Ritengo fondamentale affiancare ai controlli tecnologici campagne periodiche di phishing simulato, specificamente orientate a questa tecnica, senza acquisire credenziali o token reali.

L'obiettivo è formare i dipendenti, misurare la capacità di riconoscere il social engineering e promuovere la segnalazione tempestiva di richieste di autenticazione non avviate personalmente.

La sicurezza non dovrebbe dipendere esclusivamente dalla capacità dell'utente di riconoscere un attacco, ma dalla combinazione di formazione, controlli tecnologici e capacità di risposta.

## Conclusioni e nota personale
{: #conclusioni }

Il Device Code Phishing dimostra come la protezione delle identità non possa limitarsi alla MFA o a una soluzione di detection automatica. Ritengo che una delle competenze fondamentali di un analista sia prendere decisioni anche in presenza di informazioni incomplete, distinguendo le ipotesi investigative dalle evidenze raccolte.

Sono all'inizio del mio percorso professionale nella cybersecurity e sono particolarmente appassionato allo studio degli attacchi, delle tecnologie coinvolte e delle metodologie investigative. La complessità di questi sistemi mi ricorda quanto ci sia ancora da imparare.

Durante un incidente, ciò che riusciamo a osservare può rappresentare soltanto una parte delle attività realmente avvenute. Per questo considero fondamentale la collaborazione tra i team di sicurezza, identità, infrastrutture e applicazioni: competenze differenti permettono di costruire un quadro investigativo più completo.

Sono aperto a confronti tecnici, osservazioni costruttive, laboratori condivisi e occasioni di collaborazione. Credo che il confronto sia uno dei modi migliori per crescere professionalmente.

**Contatti:** [Francesco Giannone su LinkedIn](https://it.linkedin.com/in/francesco-giannone-24569b285)

## Riferimenti
{: #riferimenti }

- [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628.html)
- [Microsoft — Storm-2372 conducts device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)
- [Microsoft — Device Code Flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code)
- [Microsoft — Primary Refresh Token](https://learn.microsoft.com/en-us/entra/identity/devices/concept-primary-refresh-token)
- [Microsoft — Token Theft Playbook](https://learn.microsoft.com/en-us/security/operations/token-theft-playbook)
- [Microsoft — Revoke user access](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)
- [Microsoft — Advanced Hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)
- [Microsoft — SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Microsoft — AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [Microsoft — Authentication flows in Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows)
- [Microsoft — Block authentication flows](https://learn.microsoft.com/en-us/entra/identity/conditional-access/how-to-policy-authentication-flows)
- [Microsoft — Protect device registration](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-registration)
- [Microsoft — Protect security information registration](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-security-info-registration)
- [Microsoft — Require device compliance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-compliance)
- [MITRE ATT&CK](https://attack.mitre.org/)

---

*Articolo indipendente a finalità formativa e professionale, basato su fonti pubbliche. Non rappresenta la ricostruzione di un incidente aziendale. Gli esempi sono illustrativi e non contengono dati operativi reali.*

[Torna all'introduzione](#introduzione)
