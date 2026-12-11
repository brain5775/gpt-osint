import re
from urllib.parse import quote_plus
import dns.resolver, phonenumbers
from phonenumbers import PhoneNumberFormat, PhoneNumberType

def phone_type_name(v):
    return {PhoneNumberType.MOBILE:'Mobile',PhoneNumberType.FIXED_LINE:'Fixed line',PhoneNumberType.FIXED_LINE_OR_MOBILE:'Fixed line or mobile',PhoneNumberType.TOLL_FREE:'Toll-free',PhoneNumberType.VOIP:'VoIP',PhoneNumberType.UNKNOWN:'Unknown'}.get(v,'Other')
def phone_search_links(number):
    exact=f'"{number}"'; compact=re.sub(r'[\s-]','',number)
    qs=[('General public mentions',exact,'Google'),('Scam / spam complaints',f'{exact} (spam OR scam OR fraud OR "caller report")','Google'),('Caller reputation',f'{exact} (caller OR "phone number review" OR tellows)','Google'),('Business listings',f'{exact} (business OR contact OR company)','Google'),('Public Facebook pages',f'site:facebook.com {exact}','Google'),('Public Instagram pages',f'site:instagram.com {exact}','Google'),('Public LinkedIn pages',f'site:linkedin.com {exact}','Google'),('Public Telegram pages',f'site:t.me {exact}','Google'),('Bing exact number',exact,'Bing'),('Number without separators',f'"{compact}"','Google')]
    return [{'label':label,'engine':engine,'query':q,'url':('https://www.bing.com/search?q=' if engine=='Bing' else 'https://www.google.com/search?q=')+quote_plus(q)} for label,q,engine in qs]
def scan_phone(raw, region='ZZ'):
    out={'input':raw,'valid':False,'possible':False,'notes':['Carrier and number type are numbering-plan metadata, not subscriber verification.','Number portability or reassignment can make carrier metadata stale.']}
    try:
        p=phonenumbers.parse(raw.strip(),None if raw.strip().startswith('+') else region)
        from phonenumbers import carrier, timezone
        out.update({'valid':phonenumbers.is_valid_number(p),'possible':phonenumbers.is_possible_number(p),'e164':phonenumbers.format_number(p,PhoneNumberFormat.E164),'international':phonenumbers.format_number(p,PhoneNumberFormat.INTERNATIONAL),'country':phonenumbers.region_code_for_number(p),'country_code':p.country_code,'number_type':phone_type_name(phonenumbers.number_type(p)),'carrier':carrier.name_for_number(p,'en') or 'Not available','time_zones':list(timezone.time_zones_for_number(p))})
        out['public_searches']=phone_search_links(out['e164'])
    except phonenumbers.NumberParseException as e: out['error']=str(e)
    return out
def dns_records(name, kind):
    try: return [str(x).rstrip('.') for x in dns.resolver.resolve(name,kind,lifetime=4)]
    except Exception: return []
def scan_email(raw):
    email=raw.strip(); out={'input':email,'syntax_valid':False,'notes':['DNS records do not prove mailbox existence or identify its user.','No SMTP recipient probing, login attempts or password resets are performed.']}
    if len(email)>254 or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",email): out['error']='Email syntax is invalid or unsupported.'; return out
    domain=email.rsplit('@',1)[1].lower(); txt=dns_records(domain,'TXT'); mx=dns_records(domain,'MX')
    out.update({'syntax_valid':True,'domain':domain,'mx':mx,'a':dns_records(domain,'A'),'aaaa':dns_records(domain,'AAAA'),'spf':[x for x in txt if x.lower().startswith('v=spf1')],'dmarc':dns_records('_dmarc.'+domain,'TXT'),'mail_domain_configured':bool(mx),'public_searches':[{'label':'Exact email public search','url':'https://www.google.com/search?q='+quote_plus(f'"{email}"')},{'label':'Domain public search','url':'https://www.google.com/search?q='+quote_plus(domain)},{'label':'Bing exact email search','url':'https://www.bing.com/search?q='+quote_plus(f'"{email}"')}]})
    return out
