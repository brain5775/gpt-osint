
flowchart TD
    A[Enter Phone or Email] --> B{Identifier Type}
    B -->|Phone| C[Phone Validation]
    B -->|Email| D[Email Validation]
    C --> E[Public Information Collection]
    D --> F[DNS and Domain Analysis]
    D --> G[Authorized Exposure Checks]
    E --> H[Normalize and Correlate]
    F --> H
    G --> H
    H --> I[Evidence and Confidence Analysis]
    I --> J[Generate OSINT Report]
<H1>V1 Features</H1>
<table>
<tr>
    <th>Module</th>
    <th>Functionality</th>
</tr>
<tr>
    <td>Phone OSINT</td>
    <td>International validation</td>
</tr>
<tr>
    <td>Phone OSINT</td>
    <td>Country, carrier metadata, number type</td>
</tr>
<tr>
    <td>Phone OSINT</td>
    <td>Public Google search references</td>
</tr>
<tr>
    <td>Email OSINT</td>
    <td>Email syntax validation</td>
</tr>
<tr>
    <td>Email OSINT</td>
    <td>MX, A, AAAA, TXT records</td>
</tr>
<tr>
    <td>Email OSINT</td>
    <td>SPF and DMARC</td>
</tr>
<tr>
    <td>Domain OSINT</td>
    <td>RDAP registration metadata</td>
</tr>
<tr>
    <td>Reporting</td>
    <td>Print / Save PDF</td>
</tr>
<tr>
    <td>Reporting</td>
    <td>Copy investigation summary</td>
</tr> 
</table>
	
<H1>V2 Features</H1>
<table>
<tr>
    <th>Module</th>
    <th>Search capability</th>
</tr>
<tr>
    <td>General footprint</td>
    <td>Exact phone mentions</td>
</tr>
<tr>
    <td>Scam intelligence</td>
    <td>Scam, fraud and spam reports</td>
</tr>
<tr>
    <td>Caller reputation</td>
    <td>Public caller-review references</td>
</tr>
<tr>
    <td>Business intelligence</td>
    <td>Company and business listings</td>
</tr>
<tr>
    <td>Social references</td>
    <td>Facebook, Instagram, LinkedIn</td>
</tr>
<tr>
    <td>Messaging references</td>
    <td>Public Telegram-indexed pages</td>
</tr>
<tr>
    <td>Search engines</td>
    <td>Google and Bing</td>
</tr>
</table>
	
Investigator accounts

- Registration and login
- Password hashing
- User-specific case access

Case management

- Create investigation cases
- Reference IDs and investigation purpose
- Open, In Progress and Closed status

Intelligence collection

- Phone number intelligence
- Email and domain intelligence
- Public search references
- Scam/spam research starting points
- Business and public social references

Evidence management

- Evidence URL
- Analyst notes
- Source classification
- Analyst-assigned confidence

Investigation reporting

- PDF case reports
- Scan records
- Evidence register