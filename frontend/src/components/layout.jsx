"use client"

import { useState } from 'react'
import { AppBar, Toolbar, Typography, Button, Box } from '@mui/material'
import { Monitor, Settings } from 'lucide-react'

export default function Layout({ children }) {
  const [activeSection, setActiveSection] = useState('devices')

  return (
    <div className="min-h-screen">
      <AppBar position="static">
        <Toolbar>
          <Typography variant="h6" component="div" sx={{ flexGrow: 1 }}>
            EDR System
          </Typography>
          <Button 
            color="inherit" 
            startIcon={<Monitor />}
            onClick={() => setActiveSection('devices')}
            sx={{ mr: 2 }}
          >
            Devices
          </Button>
          <Button 
            color="inherit"
            startIcon={<Settings />}
            onClick={() => setActiveSection('settings')}
          >
            Settings
          </Button>
        </Toolbar>
      </AppBar>
      <Box className="container mx-auto px-4 py-8">
        {children}
      </Box>
    </div>
  )
}

