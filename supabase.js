/**
 * PhishGuard AI — Supabase Client
 * Project: gldieqlwkdfcefqkcllr
 */
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const SUPABASE_URL = 'https://gldieqlwkdfcefqkcllr.supabase.co';
const SUPABASE_KEY = 'sb_publishable_wz4Za5tE9YXcf9z_PNLoiQ_i_9Rvad2';

export const supabase = createClient(SUPABASE_URL, SUPABASE_KEY);
