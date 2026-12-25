// The vendors' own application names, mapped to one shared name. Generated from
// firewallintentconverter's src/data/app-mappings.json (MIT, same author), keeping confidence 1 only
// and dropping names that stand for more than one application.

// [shared name, Junos (without "junos:"), FortiOS, PAN-OS]; 0: no certain name.
const TABLE = [
  ['https','HTTPS','HTTPS','ssl'], ['http','HTTP','HTTP','web-browsing'], ['dns','DNS','DNS','dns'], ['ms-office365',0,'Office365','ms-office365'],
  ['ms-teams',0,'MS.Teams','ms-teams'], ['smtp','SMTP','SMTP','smtp'], ['ssh','SSH','SSH','ssh'], ['rdp','RDP','RDP','ms-rdp'],
  ['zoom',0,'Zoom','zoom'], ['webex',0,'Webex','webex'], ['ms-onedrive',0,'OneDrive','ms-onedrive'],
  ['ms-sharepoint',0,'MS.Sharepoint','ms-sharepoint'], ['gmail',0,'Gmail','gmail'], ['google-drive',0,'Google.Drive','google-drive'],
  ['google-meet',0,'Google.Meet','google-meet'], ['google-docs',0,'Google.Docs','google-docs'],
  ['outlook-web-app',0,'Outlook.Web.Access','outlook-web-app'], ['exchange-online',0,'Exchange.Online','exchange-online'], ['ntp','NTP','NTP','ntp'],
  ['ftp','FTP','FTP','ftp'], ['smb','SMB','SMB','smb'], ['sip','SIP','SIP','sip'], ['snmp','SNMP','SNMP','snmp'], ['ldap','LDAP','LDAP','ldap'],
  ['ping','PING','PING','ping'], ['ms-ad',0,'MS-AD','ms-ad'], ['imap','IMAP','IMAP','imap'], ['pop3','POP3','POP3','pop3'],
  ['dhcp','DHCP','DHCP','dhcp'], ['telnet','TELNET','TELNET','telnet'], ['mysql','MYSQL','MySQL','mysql'], ['mssql','MS-SQL','MS-SQL','ms-sql'],
  ['slack',0,'Slack','slack'], ['dropbox',0,'Dropbox','dropbox'], ['salesforce',0,'Salesforce','salesforce'],
  ['kerberos','KERBEROS','Kerberos','kerberos'], ['radius','RADIUS','RADIUS','radius'], ['tacacs','TACACS','TACACS','tacacs'],
  ['syslog','SYSLOG','SYSLOG','syslog'], ['tftp','TFTP','TFTP','tftp'], ['vnc','VNC','VNC','vnc'], ['h323','H323','H323','h323'],
  ['rtp','RTP','RTP','rtp'], ['rtsp','RTSP','RTSP','rtsp'], ['ipsec',0,'IPsec','ipsec'], ['openvpn',0,'OpenVPN','openvpn'],
  ['oracle-db','ORACLE','Oracle','oracle'], ['postgresql','POSTGRESQL','PostgreSQL','postgresql'], ['mongodb',0,'MongoDB','mongodb'],
  ['redis',0,'Redis','redis'], ['netflix',0,'Netflix','netflix'], ['twitter',0,'Twitter','twitter'], ['linkedin',0,'LinkedIn','linkedin'],
  ['instagram',0,'Instagram','instagram'], ['whatsapp',0,'WhatsApp','whatsapp'], ['skype',0,'Skype','skype'], ['citrix-ica',0,'Citrix','citrix'],
  ['aws',0,'AWS','amazon-aws'], ['azure',0,'Microsoft.Azure','ms-azure'], ['gcp',0,'Google.Cloud','google-cloud'], ['github',0,'Github','github'],
  ['gitlab',0,'GitLab','gitlab'], ['bitbucket',0,'Bitbucket','bitbucket'], ['jira',0,'JIRA','jira'], ['confluence',0,'Confluence','confluence'],
  ['servicenow',0,'ServiceNow','servicenow'], ['quic',0,'QUIC','quic'], ['wireguard',0,'WireGuard','wireguard'], ['tor',0,'Tor','tor'],
  ['bittorrent',0,'BitTorrent','bittorrent'], ['snmp-trap','SNMP-TRAP','SNMP-TRAP','snmptrap'], ['netflow','NETFLOW','NetFlow','netflow'],
  ['nfs','NFS','NFS','nfs'], ['rsync','RSYNC','Rsync','rsync'], ['bgp','BGP','BGP','bgp'], ['ospf','OSPF','OSPF','ospf'],
  ['eigrp','EIGRP','EIGRP','eigrp'], ['gre','GRE','GRE','gre'], ['l2tp','L2TP','L2TP','l2tp'], ['pptp','PPTP','PPTP','pptp'],
  ['mgcp','MGCP','MGCP','mgcp'], ['sccp','SCCP','SCCP','sccp'], ['docker',0,'Docker','docker'], ['kubernetes',0,'Kubernetes','kubernetes'],
  ['elasticsearch',0,'Elasticsearch','elasticsearch'], ['kafka',0,'Kafka','kafka'], ['rabbitmq',0,'RabbitMQ','rabbitmq'],
  ['splunk',0,'Splunk','splunk'], ['grafana',0,'Grafana','grafana'], ['prometheus',0,'Prometheus','prometheus'], ['jenkins',0,'Jenkins','jenkins'],
  ['teamviewer',0,'TeamViewer','teamviewer'], ['anydesk',0,'AnyDesk','anydesk'], ['smtps','SMTPS','SMTPS',0], ['imaps','IMAPS','IMAPS',0],
  ['pop3s','POP3S','POP3S',0], ['ldaps','LDAPS','LDAPS',0], ['ssl-vpn',0,'SSL-VPN','ssl-vpn'], ['hulu',0,'Hulu','hulu'],
  ['amazon-video',0,'Amazon.Video','amazon-video'], ['discord',0,'Discord','discord'], ['telegram',0,'Telegram','telegram'],
  ['signal',0,'Signal','signal'], ['google-workspace',0,'Google.Workspace','google-workspace'],
  ['google-calendar',0,'Google.Calendar','google-calendar'], ['ms-exchange',0,'MS-Exchange','ms-exchange'],
  ['office-online',0,'Office.Online','office-online'], ['trello',0,'Trello','trello'], ['asana',0,'Asana','asana'],
  ['monday',0,'Monday.com','monday'], ['notion',0,'Notion','notion'], ['airtable',0,'Airtable','airtable'], ['miro',0,'Miro','miro'],
  ['figma',0,'Figma','figma'], ['canva',0,'Canva','canva'], ['docusign',0,'DocuSign','docusign'],
  ['adobe-creative-cloud',0,'Adobe.Creative.Cloud','adobe-creative-cloud'], ['zendesk',0,'Zendesk','zendesk'], ['intercom',0,'Intercom','intercom'],
  ['hubspot',0,'HubSpot','hubspot'], ['shopify',0,'Shopify','shopify'], ['wordpress',0,'WordPress','wordpress'], ['wix',0,'Wix','wix'],
  ['squarespace',0,'Squarespace','squarespace'], ['cloudflare',0,'Cloudflare','cloudflare'], ['akamai',0,'Akamai','akamai'],
  ['fastly',0,'Fastly','fastly'], ['zoom-phone',0,'Zoom.Phone','zoom-phone'], ['ringcentral',0,'RingCentral','ringcentral'], ['8x8',0,'8x8','8x8'],
  ['goto-meeting',0,'GoToMeeting','goto-meeting'], ['bluejeans',0,'BlueJeans','bluejeans'], ['chime',0,'Amazon.Chime','amazon-chime'],
  ['lifesize',0,'Lifesize','lifesize'], ['pexip',0,'Pexip','pexip'], ['whereby',0,'Whereby','whereby'], ['jitsi',0,'Jitsi','jitsi'],
  ['spotify',0,'Spotify','spotify'], ['apple-music',0,'Apple.Music','apple-music'], ['pandora',0,'Pandora','pandora'],
  ['soundcloud',0,'SoundCloud','soundcloud'], ['twitch',0,'Twitch','twitch'], ['vimeo',0,'Vimeo','vimeo'],
  ['dailymotion',0,'Dailymotion','dailymotion'], ['tiktok',0,'TikTok','tiktok'], ['snapchat',0,'Snapchat','snapchat'],
  ['pinterest',0,'Pinterest','pinterest'], ['reddit',0,'Reddit','reddit'], ['quora',0,'Quora','quora'], ['medium',0,'Medium','medium'],
  ['imgur',0,'Imgur','imgur'], ['flickr',0,'Flickr','flickr'], ['tumblr',0,'Tumblr','tumblr'], ['ebay',0,'eBay','ebay'],
  ['amazon',0,'Amazon','amazon'], ['paypal',0,'PayPal','paypal'], ['stripe',0,'Stripe','stripe'], ['square',0,'Square','square'],
  ['okta',0,'Okta','okta'], ['duo',0,'Duo','duo'], ['onelogin',0,'OneLogin','onelogin'], ['ping-identity',0,'Ping.Identity','ping-identity'],
  ['auth0',0,'Auth0','auth0'], ['lastpass',0,'LastPass','lastpass'], ['1password',0,'1Password','1password'],
  ['bitwarden',0,'Bitwarden','bitwarden'], ['dashlane',0,'Dashlane','dashlane'], ['crowdstrike',0,'CrowdStrike','crowdstrike'],
  ['carbon-black',0,'Carbon.Black','carbon-black'], ['sentinelone',0,'SentinelOne','sentinelone'], ['zscaler',0,'Zscaler','zscaler'],
  ['proofpoint',0,'Proofpoint','proofpoint'], ['mimecast',0,'Mimecast','mimecast'],
  ['symantec-endpoint',0,'Symantec.Endpoint','symantec-endpoint-protection'], ['trend-micro',0,'Trend.Micro','trend-micro'],
  ['sophos',0,'Sophos','sophos'], ['checkpoint',0,'Check.Point','checkpoint'], ['fortinet',0,'Fortinet','fortinet'],
  ['cisco-umbrella',0,'Cisco.Umbrella','cisco-umbrella'], ['cloudflare-warp',0,'Cloudflare.WARP','cloudflare-warp'],
  ['tailscale',0,'Tailscale','tailscale'], ['zerotier',0,'ZeroTier','zerotier'], ['nordvpn',0,'NordVPN','nordvpn'],
  ['expressvpn',0,'ExpressVPN','expressvpn'], ['datadog',0,'Datadog','datadog'], ['new-relic',0,'New.Relic','new-relic'],
  ['pagerduty',0,'PagerDuty','pagerduty'], ['opsgenie',0,'Opsgenie','opsgenie'], ['statuspage',0,'Statuspage','statuspage'],
  ['nagios',0,'Nagios','nagios'], ['zabbix',0,'Zabbix','zabbix'], ['icinga',0,'Icinga','icinga'], ['ansible',0,'Ansible','ansible'],
  ['puppet',0,'Puppet','puppet'], ['chef',0,'Chef','chef'], ['terraform',0,'Terraform','terraform'], ['vault',0,'Vault','vault'],
  ['consul',0,'Consul','consul'], ['etcd',0,'etcd','etcd'], ['memcached','MEMCACHED','Memcached','memcached'],
  ['cassandra',0,'Cassandra','cassandra'], ['couchdb',0,'CouchDB','couchdb'], ['influxdb',0,'InfluxDB','influxdb'], ['neo4j',0,'Neo4j','neo4j'],
  ['cockroachdb',0,'CockroachDB','cockroachdb'], ['clickhouse',0,'ClickHouse','clickhouse'], ['presto',0,'Presto','presto'],
  ['apache-spark',0,'Apache.Spark','apache-spark'], ['hadoop',0,'Hadoop','hadoop'], ['apache-hive',0,'Apache.Hive','apache-hive'],
  ['snowflake',0,'Snowflake','snowflake'], ['databricks',0,'Databricks','databricks'], ['tableau',0,'Tableau','tableau'],
  ['power-bi',0,'Power.BI','power-bi'], ['looker',0,'Looker','looker'], ['qlik',0,'Qlik','qlik'], ['alteryx',0,'Alteryx','alteryx'],
  ['sap',0,'SAP','sap'], ['oracle-ebs',0,'Oracle.EBS','oracle-ebs'], ['workday',0,'Workday','workday'], ['concur',0,'Concur','concur'],
  ['adp',0,'ADP','adp'], ['quickbooks',0,'QuickBooks','quickbooks'], ['xero',0,'Xero','xero'], ['netsuite',0,'NetSuite','netsuite'],
  ['google-play',0,'Google.Play','google-play'], ['icloud',0,'Apple.iCloud','icloud'], ['ms-update',0,'MS.Windows.Update','ms-update'],
];

const column = (index, prefix) => new Map(TABLE.filter((row) => row[index]).map((row) => [`${prefix}${row[index]}`, row[0]]));
const BY_VENDOR = new Map([['srx', column(1, 'junos:')], ['fortigate', column(2, '')], ['panos', column(3, '')]]);

/**
 * The name two vendors share for an application, or null when there is none for certain.
 * @param {'srx'|'fortigate'|'panos'} vendor
 * @param {string} name the vendor's own name, such as "junos:HTTPS"
 * @returns {string|null}
 */
export const sharedAppName = (vendor, name) => BY_VENDOR.get(vendor)?.get(name) ?? null;
