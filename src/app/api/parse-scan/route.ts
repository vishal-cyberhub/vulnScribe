/* eslint-disable @typescript-eslint/no-explicit-any */
import { NextRequest, NextResponse } from 'next/server';
import { parseNmapXML } from '@/lib/nmapParser';

export async function POST(request: NextRequest) {
  try {
    let xmlContent = '';
    const contentType = request.headers.get('content-type') || '';

    if (contentType.includes('multipart/form-data')) {
      const formData = await request.formData();
      const file = formData.get('file');
      
      if (!file) {
        return NextResponse.json(
          { error: 'No file was uploaded. Please select a file to parse.' },
          { status: 400 }
        );
      }

      if (file instanceof File) {
        xmlContent = await file.text();
      } else {
        return NextResponse.json(
          { error: 'Invalid upload format. Expected a file.' },
          { status: 400 }
        );
      }
    } else {
      // Fallback: read raw request body text
      xmlContent = await request.text();
    }

    if (!xmlContent || xmlContent.trim() === '') {
      return NextResponse.json(
        { error: 'The uploaded file is empty or contains no content.' },
        { status: 400 }
      );
    }

    const findings = parseNmapXML(xmlContent);
    return NextResponse.json(findings, { status: 200 });

  } catch (error: any) {
    return NextResponse.json(
      { error: error?.message || 'An error occurred while parsing the Nmap XML file.' },
      { status: 400 }
    );
  }
}
