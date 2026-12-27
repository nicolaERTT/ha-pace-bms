"""Read-only C1/C2 decoding, FrmMain.cs 3617–3688; C2 not yet captured."""
def clean(data):
    if any(b!=0 and not 32<=b<=126 for b in data): raise ValueError('nonprintable identity')
    return data.decode('ascii').replace('\0','').replace(' ','')
def firmware(response):
    if len(response.data)!=20: raise ValueError('unqualified C1 length')
    value=clean(response.data).lstrip('0')
    if not value: raise ValueError('empty firmware')
    return value
def identifiers(response):
    if len(response.data)<20: raise ValueError('short C2')
    return {'barcode':clean(response.data[:20]),'pack_serial':clean(response.data[20:]),'identity_qualified':False}
